"""Tests for recoverage.cli — CLI commands via CliRunner and export formatting."""

from __future__ import annotations

import csv
import importlib.metadata
import io
import json
import logging
import os
import socket
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from unittest import mock

import pytest
import typer
from conftest import HAS_DB, path_the_filesystem_holds
from coverage_fixture import cell, coverage_dir, write_coverage
from rebrew.coverage.toml import CoverageTomlError
from rich.text import Text
from typer.testing import CliRunner

from recoverage import cli, clock, devserver, metrics, server
from recoverage.cli import ExportFormat, app
from recoverage.devserver import _server_class_for

runner = CliRunner()

# Half the CLI verdict (stats/export/check) sits behind ``skipif(not HAS_DB)``:
# bare ``pytest tests/test_cli.py`` answers green with those classes skipped
# when the synthetic coverage is absent -- a gate that passes without doing
# the work. The refusal lives in conftest's ``pytest_runtest_setup`` hook
# (the one arm for every HAS_DB-gated module, under any
# ``RECOVERAGE_REQUIRE_*`` knob); this module's import-time copy refused
# only here and only under ``RECOVERAGE_REQUIRE_DB``, a knob no gate set,
# so the other modules' campaigns skipped green while this one was
# already covered. No second arm here.


def _error_body(result: Any) -> dict[str, Any]:
    """The clispec error object. JSON mode writes it as the last stderr line."""
    text = result.stderr or result.output
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    assert lines, result.output
    body = json.loads(lines[-1])
    error = body["error"]
    assert isinstance(error, dict)
    assert "message" in error and "hint" in error and "kind" in error
    return error


def _listen_once(**kwargs: Any) -> None:
    """Stand in for ``bottle_app.run``: bind the server class ``serve`` passed
    on a free port, which runs the on-listening hook the banner waits for,
    then close it without serving."""
    server = kwargs["server_class"]((kwargs["host"], 0), kwargs["handler_class"])
    server.server_close()


# ── Version command ───────────────────────────────────────────────


class TestColorOptOut:
    """`--no-color`, NO_COLOR, and TERM=dumb must all silence the escapes.

    Click only strips ANSI when the stream is not a TTY, so on a terminal
    these three conditions were previously ignored and every error, warning,
    and check verdict carried escape codes into a color_forced log.  Every
    invocation passes color=True, which is what makes the escapes visible at
    all, and clears NO_COLOR/TERM unless the test is about one of them.
    """

    @pytest.fixture(autouse=True)
    def _colored_terminal(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("NO_COLOR", raising=False)
        monkeypatch.setenv("TERM", "xterm-256color")

    def test_success_uses_the_shared_rgb_palette(self) -> None:
        result = runner.invoke(app, ["check", "--min-coverage", "0"], color=True)
        assert result.exit_code == 0
        assert "\x1b[38;2;30;134;79m" in result.output

    def test_color_enabled_by_default(self) -> None:
        result = runner.invoke(app, ["check", "--min-coverage", "0"], color=True)
        assert result.exit_code == 0
        assert "\x1b[" in result.output

    def test_no_color_flag(self) -> None:
        result = runner.invoke(app, ["--no-color", "check", "--min-coverage", "0"], color=True)
        assert result.exit_code == 0
        assert "\x1b[" not in result.output

    def test_no_color_env(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("NO_COLOR", "1")
        result = runner.invoke(app, ["check", "--min-coverage", "0"], color=True)
        assert result.exit_code == 0
        assert "\x1b[" not in result.output

    @pytest.mark.parametrize("value", ["", "   "])
    def test_no_color_present_but_empty_still_disables_color(
        self, value: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The no-color.org spec honors NO_COLOR whenever it is present,
        even empty: a unit file spelling ``NO_COLOR=`` must not emit
        escapes into a log file where they read as garbage."""
        monkeypatch.setenv("NO_COLOR", value)
        result = runner.invoke(app, ["check", "--min-coverage", "0"], color=True)
        assert result.exit_code == 0
        assert "\x1b[" not in result.output

    @pytest.mark.parametrize(
        "argv",
        [
            ["check", "--min-coverage", "200"],
            ["stats"],
            ["export", "--format", "csv"],
            ["config"],
            ["open", "--port", "99999"],
        ],
    )
    def test_no_color_after_the_subcommand(self, argv: list[str]) -> None:
        """The flag is declared on every command, not only on the group.

        A flag that can only be spelled before the subcommand is a usage
        error in the position a user reaches for first, and that position is
        where every other flag goes.  `check` with an out-of-range threshold
        is the command that prints without a coverage database, so it also
        carries the color assertion; the rest only have to parse.
        """
        result = runner.invoke(app, [*argv, "--no-color"], color=True)
        assert "No such option" not in result.output
        if argv[0] == "check":
            assert result.exit_code == 2
            assert "\x1b[" not in result.stderr

    def test_dumb_terminal(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("TERM", "dumb")
        result = runner.invoke(app, ["check", "--min-coverage", "0"], color=True)
        assert result.exit_code == 0
        assert "\x1b[" not in result.output

    def test_opt_out_does_not_leak_into_the_next_run(self) -> None:
        """The global flag is per invocation, not sticky process state."""
        first = runner.invoke(app, ["--no-color", "check", "--min-coverage", "0"], color=True)
        assert first.exit_code == 0
        assert "\x1b[" not in first.output, "the opt-out run must already be uncolored"
        result = runner.invoke(app, ["check", "--min-coverage", "0"], color=True)
        assert result.exit_code == 0
        assert "\x1b[" in result.output

    def test_errors_honor_the_opt_out(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The stderr error path takes the same route as the verdicts."""
        monkeypatch.setenv("NO_COLOR", "1")
        result = runner.invoke(app, ["check", "--min-coverage", "200"], color=True)
        assert result.exit_code == 2
        assert "\x1b[" not in result.stderr

    @pytest.mark.parametrize(
        ("argv", "env"),
        [
            (["open", "--port", "99999"], {}),
            (["serve", "--port", "99999"], {}),
            # `stats` validates the environment through _check_env_or_exit;
            # an empty RECOVERAGE_SNAPSHOTS is the one setting every command reads.
            (["stats"], {"RECOVERAGE_SNAPSHOTS": ""}),
        ],
        ids=["open-port", "serve-config", "bad-environment"],
    )
    def test_config_error_paths_honor_the_opt_out(
        self, argv: list[str], env: dict[str, str], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Every exit-2 configuration error colors through _secho, not
        typer.secho: a bare secho ignored all three opt-outs and still wrote
        red escapes into a color_forced log.  `serve` and `open` exit before
        they do any work, so neither starts a listener."""
        monkeypatch.setenv("NO_COLOR", "1")
        for name, value in env.items():
            monkeypatch.setenv(name, value)
        result = runner.invoke(app, argv, color=True)
        assert result.exit_code == 2, result.output
        assert "\x1b[" not in result.stderr

    @pytest.mark.parametrize(
        "argv",
        [
            ["--no-color", "--help"],
            ["--help"],
            ["stats", "--no-color", "--help"],
            ["--no-color", "stats", "--help"],
            ["stats", "--help"],
            ["--no-color", "--bogus"],
            ["--bogus"],
            ["stats", "--no-color", "--bogus"],
            ["--no-color", "stats", "--bogus"],
            ["stats", "--bogus"],
            ["--no-color", "bogus"],
            ["bogus"],
        ],
    )
    def test_help_and_usage_errors_honor_the_opt_out(
        self, argv: list[str], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """--help and usage errors render before any callback runs.

        Click validates every option before a callback, and Typer's
        Rich help/usage renderer reads its terminal switch at module
        load, so the command body's own opt-out cannot reach either:
        without the argv scan at import, ``--no-color --help`` and
        ``--no-color --bogus`` answered colored under FORCE_COLOR
        while the verdicts beside them honored the flag.  Driven
        through a real interpreter: CliRunner passes argv explicitly
        and the scan reads sys.argv, as a console script would.
        """
        import subprocess

        monkeypatch.setenv("FORCE_COLOR", "1")
        monkeypatch.delenv("_TYPER_FORCE_DISABLE_TERMINAL", raising=False)
        asked = "--no-color" in argv
        completed = subprocess.run(
            [sys.executable, "-m", "recoverage", *argv],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        # Windows Rich colours a std stream whose fd has no VT console
        # (this pipe) through the legacy console API, not ANSI escapes, so
        # the pipe carries none there with or without the opt-out.
        escapes = not asked and sys.platform != "win32"
        assert ("\x1b[" in (completed.stdout + completed.stderr)) is escapes

    @pytest.mark.skipif(not HAS_DB, reason="no coverage documents")
    def test_stats_table_honors_the_opt_out(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """`stats` renders through Rich, which detects NO_COLOR and TERM=dumb
        itself but cannot see the --no-color flag; the table is the widest
        colored surface the CLI has, so the flag has to reach the Console.

        FORCE_COLOR is what makes Rich emit color into a pipe, the state a
        redirected run is in. Rich chooses the terminal's color encoding and
        no_color keeps text attributes, so inspect colors independently of bold.
        """
        monkeypatch.setenv("FORCE_COLOR", "1")
        colored = runner.invoke(app, ["stats"], color=True)
        assert colored.exit_code == 0, colored.output
        assert any(span.style.color for span in Text.from_ansi(colored.stdout).spans)

        plain = runner.invoke(app, ["--no-color", "stats"], color=True)
        assert plain.exit_code == 0, plain.output
        assert not any(span.style.color for span in Text.from_ansi(plain.stdout).spans)


# ── Version command ───────────────────────────────────────────────


class TestVersionFlag:
    def test_version_prints_version(self) -> None:
        from recoverage import __version__

        result = runner.invoke(app, ["--version"])
        assert result.exit_code == 0
        assert result.output.strip() == f"recoverage {__version__}"

    def test_version_falls_back_to_the_module_constant(self) -> None:
        """`--version` answers from the tree's own version when metadata is gone.

        ``__version__`` is the single source of truth and the installed
        distribution's metadata is only a second copy of it.  A tree whose
        metadata is absent (an editable install whose ``.dist-info`` was
        pruned, a vendored checkout, a zipapp built from the sources) raised
        ``PackageNotFoundError`` out of the eager option callback, so the one
        question a script asks before anything else answered with a traceback
        and exit 1.
        """
        from recoverage import __version__

        def no_metadata(name: str) -> str:
            raise importlib.metadata.PackageNotFoundError(name)

        with mock.patch.object(importlib.metadata, "version", no_metadata):
            result = runner.invoke(app, ["--version"])
        assert result.exit_code == 0, result.output
        assert result.output.strip() == f"recoverage {__version__}"
        assert "Traceback" not in result.output
        assert "PackageNotFoundError" not in result.output

    def test_version_ignores_stale_distribution_metadata(self) -> None:
        """No surface may name a different release than the code it is running.

        ``__version__`` is the single source of truth; an installed
        distribution's METADATA is a second copy of it that uv, pip and a
        vendored checkout write whenever they last synced.  Reading it let this
        one flag report a release the rest of the same process did not: a
        checkout installed at 4.1.2 and bumped to 4.2.0 since answered
        ``recoverage 4.1.2`` here while ``/api/health`` and Potato Mode served
        4.2.0, so one process named two releases at once.  Absent metadata is
        only the half of that this flag used to be tested for.
        """
        from recoverage import __version__

        stale = "0.0.1"
        assert stale != __version__

        def old_metadata(name: str) -> str:
            return stale

        with mock.patch.object(importlib.metadata, "version", old_metadata):
            result = runner.invoke(app, ["--version"])
        assert result.exit_code == 0, result.output
        assert result.output.strip() == f"recoverage {__version__}"


class TestHelpOptionNames:
    """`-h` is the alias the man page documents, on the group and every command.

    The man page lists `-h, --help`, and `-h` is the spelling a POSIX reader
    reaches for first, so a tree that only accepted `--help` made the page
    wrong. The context setting covers the group and every subcommand, and no
    command claims `-h` for anything else.
    """

    COMMANDS = (
        (),
        ("serve",),
        ("stats",),
        ("export",),
        ("check",),
        ("regen",),
        ("open",),
        ("config",),
    )

    def test_short_help_works_everywhere_long_help_does(self) -> None:
        for command in self.COMMANDS:
            short = runner.invoke(app, [*command, "-h"])
            long = runner.invoke(app, [*command, "--help"])
            assert short.exit_code == 0, (command, short.output)
            assert short.output == long.output, command


class TestRebuildAdvice:
    """Every place the CLI tells a user how to build the documents.

    `rebrew coverage build` runs the catalog analysis in process, so an advice
    string naming a separate `rebrew catalog` step sends a user looking for
    a command they do not have to run. Both spellings are pinned here, since
    they are separate strings in the source and one can drift alone.
    """

    def test_help_names_only_the_command_that_writes_the_documents(self) -> None:
        result = runner.invoke(app, ["--help"])
        assert result.exit_code == 0
        prerequisites = result.output.split("Prerequisites:")[1]
        assert "canonical metadata" in " ".join(prerequisites.split())
        assert "rebrew catalog" not in prerequisites

    def test_the_database_error_hint_names_only_build_db(self) -> None:
        assert "rebrew catalog" not in cli._REBUILD_HINT
        assert "project inputs" in cli._REBUILD_HINT


class TestBareInvocationServes:
    """`recoverage` with no arguments serves the dashboard.

    Click's "Missing command" is what a user standing in a rebrew project
    directory used to get, which is the one answer that helps nobody: the
    dashboard is the only thing most invocations want, and `serve` is the
    only spelling of it that requires remembering the subcommand.  Any
    argument at all keeps click's own answer, so `recoverage --help` still
    prints help and `recoverage --version` still prints the version.
    """

    def test_bare_argv_runs_serve(self) -> None:
        assert cli._argv_with_default_command(["recoverage"]) == ["recoverage", "serve"]

    @pytest.mark.parametrize(
        "argv",
        [
            ["recoverage", "serve"],
            ["recoverage", "stats"],
            ["recoverage", "serve", "--port", "9000"],
            ["recoverage", "--no-color", "stats"],
            ["recoverage", "--help"],
        ],
    )
    def test_any_argument_is_left_alone(self, argv: list[str]) -> None:
        assert cli._argv_with_default_command(argv) == argv

    @pytest.mark.parametrize(
        "argv",
        [
            ["recoverage", "--no-color"],
            ["recoverage", "--version", "--no-color"],
        ],
    )
    def test_a_group_flag_alone_still_serves(self, argv: list[str]) -> None:
        # The group flags are documented as accepted before the subcommand,
        # so the bare form reaches `serve` too.  `--version` is eager and
        # ends the invocation, appended token or not.
        expected = argv if "--version" in argv else [*argv, "serve"]
        assert cli._argv_with_default_command(argv) == expected

    def test_a_finished_serve_leaves_no_watcher_thread(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """serve starts the DB watcher and must stop it on its way out, or the
        thread outlives serve() in the process that called it."""
        import threading

        from recoverage import api

        class _StubApp:
            @staticmethod
            def run(**kwargs: Any) -> None:
                _listen_once(**kwargs)
                assert api._db_watcher() is not None, "serve did not start the watcher"
                raise KeyboardInterrupt

        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(api, "_snapshot_db_mtime", lambda: None)
        monkeypatch.setattr("recoverage.webapp.app", _StubApp)
        monkeypatch.setattr(cli, "open_browser", lambda _url: None)
        monkeypatch.setattr(sys, "argv", ["recoverage", "serve"])
        with pytest.raises(SystemExit) as exc:
            cli.main()
        assert exc.value.code == 0
        capsys.readouterr()
        assert [t for t in threading.enumerate() if t.name == "recoverage-db-watcher"] == []

    def test_bare_run_reaches_the_server(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # End to end through the entry point, with the listener stubbed: the
        # proof is that `serve`'s banner is printed, not click's error.
        class _StubApp:
            @staticmethod
            def run(**kwargs: Any) -> None:
                _listen_once(**kwargs)
                raise KeyboardInterrupt

        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr("recoverage.webapp.app", _StubApp)
        monkeypatch.setattr(cli, "open_browser", lambda _url: None)
        monkeypatch.setattr(sys, "argv", ["recoverage"])
        with pytest.raises(SystemExit) as exc:
            cli.main()
        assert exc.value.code == 0
        out = capsys.readouterr().out
        assert "Serving coverage dashboard at" in out
        assert "Missing command" not in out

    def test_a_group_flag_before_the_subcommand_reaches_the_server(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        class _StubApp:
            @staticmethod
            def run(**kwargs: Any) -> None:
                _listen_once(**kwargs)
                raise KeyboardInterrupt

        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr("recoverage.webapp.app", _StubApp)
        monkeypatch.setattr(cli, "open_browser", lambda _url: None)
        monkeypatch.setattr(sys, "argv", ["recoverage", "--no-color"])
        with pytest.raises(SystemExit) as exc:
            cli.main()
        assert exc.value.code == 0
        out = capsys.readouterr().out
        assert "Serving coverage dashboard at" in out
        assert "Missing command" not in out


class TestLogStamp:
    """The log line's time stamp must place a record on a timeline.

    A bare "%H:%M:%S" cannot: 23:59 and 00:01 read as the same moment, and a
    log spanning a fall-back transition prints its repeated hour twice with
    nothing to tell the two apart.  The offset matters for the same reason —
    a reader must not have to assume the host's zone to place a line.

    The stamp is local time with the offset attached, so the expected strings
    below only hold under a known zone: the fixture pins TZ=UTC and the third
    test reads the offset off the line instead of assuming one.
    """

    @pytest.fixture(autouse=True)
    def _utc(self, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
        import time

        if not hasattr(time, "tzset"):
            pytest.skip("no time.tzset() on this platform")
        previous = os.environ.get("TZ")
        monkeypatch.setenv("TZ", "UTC")
        time.tzset()
        yield
        # Restore before tzset(), or the process keeps the C library reading
        # the fixture's zone for every later test in the session.
        if previous is None:
            monkeypatch.delenv("TZ", raising=False)
        else:
            monkeypatch.setenv("TZ", previous)
        time.tzset()

    def _formatted(self, when: float) -> str:
        import logging

        formatter = logging.Formatter(
            cli.LOG_FORMAT, datefmt=cli.LOG_DATEFMT, defaults={"request_id": "-"}
        )
        record = logging.LogRecord("recoverage", logging.INFO, __file__, 1, "hello", (), None)
        record.created = when
        return formatter.format(record)

    def test_stamp_carries_date_and_offset(self) -> None:
        # 2023-11-14T22:13:20Z, an ordinary instant, read in UTC.
        assert self._formatted(1_700_000_000.0).startswith("2023-11-14 22:13:20+0000 ")

    def test_stamp_distinguishes_two_instants_a_day_apart(self) -> None:
        day_one = self._formatted(1_700_000_000.0)
        day_two = self._formatted(1_700_000_000.0 + 86_400)
        assert day_one != day_two
        assert day_two.startswith("2023-11-15 22:13:20+0000 ")

    def test_offset_moves_with_the_host_zone(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The stamp is local, and says which local: the same instant reads
        differently under two zones, and the offset tells the reader which."""
        import time

        if not hasattr(time, "tzset"):
            pytest.skip("no time.tzset() on this platform")
        stamp = self._formatted(1_700_000_000.0)
        monkeypatch.setenv("TZ", "Asia/Tokyo")
        time.tzset()
        try:
            tokyo = self._formatted(1_700_000_000.0)
        finally:
            time.tzset()
        assert stamp != tokyo
        assert tokyo.startswith("2023-11-15 07:13:20+0900 ")


class TestClockStampedFilter:
    """The stamp on a served log line comes from `clock`, not from `time`.

    `logging` fills `record.created` from `time.time()` when the record is
    built, and `%(asctime)s` renders that field, so the stamp was the one
    wall-clock reading under `src/recovery/` that bypassed the `clock` seam
    while every other one read `clock.wall_time()`. A run driven from a single
    patched clock therefore wrote two different instants for the same event,
    and a replay could not be diffed against the run it replays.

    The tests drive the filter rather than the formatter: the formatter only
    ever renders `record.created`, which is what `TestLogStamp` above pins, so
    the seam under test is the one that fills the field.
    """

    @staticmethod
    def _filtered(monkeypatch: pytest.MonkeyPatch, when: float) -> float:
        import logging

        from recoverage import clock

        monkeypatch.setattr(clock, "wall_time", lambda: when)
        record = logging.LogRecord("recoverage", logging.INFO, __file__, 1, "hello", (), None)
        # logging's own stamp, which the filter must not be reading.
        record.created = 0.0
        assert cli.ClockStampedFilter().filter(record) is True
        return record.created

    def test_the_stamp_is_the_clock_reading(self, monkeypatch: pytest.MonkeyPatch) -> None:
        assert self._filtered(monkeypatch, 1_700_000_000.0) == 1_700_000_000.0

    def test_the_stamp_ignores_the_instant_logging_chose(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The point of the filter: logging's own `time.time()` is not the source.

        Exact, not ``!= 0.0``: a filter reading ``time.time()`` (or anything
        but the patched clock) would also clear 0.0, and a filter stamping a
        constant would clear it too — both would pass a non-equality check
        while writing the wrong instant into every replayed line.
        """
        assert self._filtered(monkeypatch, 1_700_000_000.0) == 1_700_000_000.0

    def test_two_runs_of_one_seed_write_the_same_line(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The replay property: one patched clock, one line, byte for byte.

        Two records built a moment apart under a frozen clock carry the same
        stamp, so the diff of two replays is empty. This is the whole claim the
        filter exists to make, asserted on the formatted line rather than on
        the field, because the line is what a replay is diffed against.
        """
        import logging

        from recoverage import clock

        monkeypatch.setattr(clock, "wall_time", lambda: 1_700_000_000.0)
        formatter = cli.StructuredFormatter(
            cli.LOG_FORMAT, datefmt=cli.LOG_DATEFMT, defaults={"request_id": "-"}
        )
        stamp_filter = cli.ClockStampedFilter()

        def one_line(message: str) -> str:
            record = logging.LogRecord("recoverage", logging.INFO, __file__, 1, message, (), None)
            stamp_filter.filter(record)
            return formatter.format(record)

        assert one_line("GET /api/health 200") == one_line("GET /api/health 200")

    def test_configured_handler_carries_the_filter(self) -> None:
        """`_configure_logging` is the one place a record enters stderr.

        A filter nothing attaches is a class no run reaches: the field would
        keep logging's stamp in production while the tests above passed against
        a seam nothing uses. Driven through the real entry point, asserting
        the handler the root logger ends up with.
        """
        import logging

        root = logging.getLogger()
        previous_handlers = root.handlers[:]
        previous_level = root.level
        try:
            root.handlers.clear()
            cli._configure_logging(logging.WARNING)
            assert any(isinstance(f, cli.ClockStampedFilter) for f in root.handlers[0].filters), [
                type(f).__name__ for f in root.handlers[0].filters
            ]
        finally:
            for handler in root.handlers[:]:
                root.removeHandler(handler)
            root.handlers[:] = previous_handlers
            root.setLevel(previous_level)

    def test_a_second_call_replaces_the_first_handler_and_level(self) -> None:
        """A repeat `_configure_logging` must not be a silent no-op.

        `logging.basicConfig` ignores every call after the root logger has a
        handler, so a second serve in one process kept the first run's
        handler and level and dropped the new one's.  The replacement is
        recoverage's own handler only: a foreign handler a host installed
        stays, and no handler accumulates per call.
        """
        import logging

        root = logging.getLogger()
        previous_handlers = root.handlers[:]
        previous_level = root.level
        try:
            root.handlers.clear()
            cli._configure_logging(logging.WARNING)
            first = root.handlers[0]
            foreign = logging.NullHandler()
            root.addHandler(foreign)
            cli._configure_logging(logging.DEBUG)
            assert root.level == logging.DEBUG, "the second call's level was dropped"
            assert first not in root.handlers, "the first run's handler was left installed"
            assert foreign in root.handlers, "a foreign handler was removed"
            assert len(root.handlers) == 2, "handlers accumulated across calls"
        finally:
            for handler in root.handlers[:]:
                root.removeHandler(handler)
            root.handlers[:] = previous_handlers
            root.setLevel(previous_level)

    def test_a_spent_handler_goes_quiet_instead_of_tracebacking(self) -> None:
        """A handler whose stream its owner closed must drop records silently.

        It outlives the run that installed it in a long-lived process; the
        next run's stderr is a different stream, and writing this handler's
        record there -- or raising "Logging error" there -- puts one run's
        lines into another run's output.
        """
        import io
        import logging
        import sys

        root = logging.getLogger()
        previous_handlers = root.handlers[:]
        previous_level = root.level
        try:
            root.handlers.clear()
            cli._configure_logging(logging.WARNING)
            handler = root.handlers[0]
            spent = io.StringIO()
            handler.setStream(spent)
            spent.close()
            # A guardless emit would write (and raise into logging's
            # handleError) on the spent stream, putting a traceback on the
            # CURRENT stderr -- a later run's output. Point stderr at a
            # witness stream: nothing may land there, and the handler must
            # stay bound to the spent stream rather than rebind to it.
            witness = io.StringIO()
            real_stderr = sys.stderr
            try:
                sys.stderr = witness  # type: ignore[assignment]
                handler.emit(
                    logging.LogRecord(
                        "recoverage", logging.WARNING, __file__, 1, "spent probe", (), None
                    )
                )
            finally:
                sys.stderr = real_stderr
            assert witness.getvalue() == "", witness.getvalue()
            assert handler.stream is spent
            assert spent.closed
        finally:
            for h in root.handlers[:]:
                root.removeHandler(h)
            root.handlers[:] = previous_handlers
            root.setLevel(previous_level)


class TestLogfmtIsTheLoggingSetupSpelling:
    """``recoverage.logfmt`` re-exports ``logging_setup``, it does not fork it.

    Two same-named classes in two leaf modules meant the "same pair every
    process writes through" guarantee was false: identity and ``isinstance``
    differed by spelling, and a fix landed in one copy left the other stale.
    One implementation, two spellings -- pinned here so the duplication
    cannot regrow silently.
    """

    def test_both_spellings_name_the_same_objects(self) -> None:
        from recoverage import logfmt, logging_setup

        assert logfmt.ClockStampedFilter is logging_setup.ClockStampedFilter
        assert logfmt.StructuredFormatter is logging_setup.StructuredFormatter
        assert logfmt.StderrHandler is logging_setup._StderrHandler
        assert logfmt.LOG_FORMAT == logging_setup.LOG_FORMAT
        assert logfmt.LOG_DATEFMT == logging_setup.LOG_DATEFMT
        assert cli.StructuredFormatter is logfmt.StructuredFormatter
        assert cli._StderrHandler is logfmt.StderrHandler


class TestStructuredFormatter:
    """A record's named fields must render as fields, not only as prose.

    The request line reads the same either way; what the fields buy is that an
    aggregator can filter on a status or a route without parsing the message.
    A record carrying none renders exactly as the plain format did, because
    loggers this package does not own (bottle, rebrew) and the CLI's own lines
    have no fields and must not grow invented ones.
    """

    @staticmethod
    def _formatted(fields: dict[str, object] | None) -> str:
        import logging

        formatter = cli.StructuredFormatter(
            cli.LOG_FORMAT, datefmt=cli.LOG_DATEFMT, defaults={"request_id": "-"}
        )
        record = logging.LogRecord("recoverage", logging.WARNING, __file__, 1, "boom", (), None)
        if fields is not None:
            record.__dict__.update(fields)
        return formatter.format(record)

    def test_fields_render_as_key_value_pairs(self) -> None:
        line = self._formatted(
            {"log_fields": {"method": "GET", "path": "/api/health", "status": 200}}
        )
        assert 'method="GET"' in line
        assert 'path="/api/health"' in line
        assert "status=200" in line
        assert "boom method=" in line

    def test_a_value_with_a_quote_stays_one_field(self) -> None:
        """JSON encoding, so a quoted value cannot forge a second field.

        Without the quotes a path carrying `x=` would be read as its own field
        by any aggregator that splits the line on spaces.
        """
        line = self._formatted({"log_fields": {"reason": 'broken "x" and y'}})
        tail = line.split("boom ", 1)[1]
        assert tail.count("=") == 1
        assert json.loads(tail.split("=", 1)[1]) == 'broken "x" and y'

    def test_a_record_without_fields_is_unchanged(self) -> None:
        line = self._formatted(None)
        assert line.endswith("boom")

    def test_a_foreign_loggers_record_is_unchanged(self) -> None:
        import logging

        formatter = cli.StructuredFormatter(
            cli.LOG_FORMAT, datefmt=cli.LOG_DATEFMT, defaults={"request_id": "-"}
        )
        record = logging.LogRecord("bottle", logging.INFO, __file__, 1, "hello", (), None)
        assert formatter.format(record).endswith("hello")

    def test_a_broken_duration_shape_decides_nothing_in_the_fields(self) -> None:
        """``request_log_fields`` omits a duration the counters refuse.

        ``math.isfinite`` alone raised on a string, a bool or an int past
        float range out of every line a broken clock read reached. The
        field must be omitted (decides nothing) on every such shape, and
        a real sample must still land — driven through a real request so
        the method/path reads the helper makes are the production ones.
        """
        from conftest import wsgi_get

        assert wsgi_get("/api/health")[0].startswith("200")
        for broken in ("5", True, 10**400, float("nan"), float("inf"), -1.0):
            fields = server.request_log_fields(200, broken)  # type: ignore[arg-type]
            context = fields[server.LOG_FIELDS_ATTR]
            assert "duration_ms" not in context, (broken, context)
        good = server.request_log_fields(200, 5.0)[server.LOG_FIELDS_ATTR]
        assert good["duration_ms"] == 5.0

    def test_a_non_json_field_value_does_not_lose_the_line(self) -> None:
        """A formatter that raises on a field value loses the whole record.

        ``logging`` replaces a raising ``format`` with a "Logging error"
        traceback, so a non-finite float (JSON has no ``NaN`` token a
        strict aggregator accepts), an int past the digit limit, bytes, or
        a mixed-type key set must still render the message line, with the
        offending value spelled safely instead of raising.
        """
        for fields in (
            {"log_fields": {"ratio": float("nan")}},
            {"log_fields": {"ratio": float("inf")}},
            {"log_fields": {"count": 10**5000}},
            {"log_fields": {"blob": b"bytes"}},
            {"log_fields": {"tags": {"a", "b"}}},
            {"log_fields": {1: "a", "b": 2}},
            {"log_fields": {"nested": {"deep": [1, float("nan")]}}},
        ):
            line = self._formatted(fields)  # type: ignore[arg-type]
            assert "boom" in line, fields
            assert "NaN" not in line
            assert "Infinity" not in line
            assert "Logging error" not in line

    def test_an_untrusted_arg_cannot_forge_a_second_log_line(self) -> None:
        """A slot path or strerror carrying LF reaching the formatter raw
        used to split one WARNING into two lines, the second reading as a
        fresh record.  The formatter escapes the whole rendered message,
        so the guarantee holds for every caller, not only the ones that
        remember to escape each argument."""
        import logging as _logging

        formatter = cli.StructuredFormatter()

        def record(message: str, args: tuple[object, ...]) -> _logging.LogRecord:
            rec = _logging.LogRecord(
                "recoverage", _logging.WARNING, __file__, 1, message, args, None
            )
            rec.__dict__.update(cli.metrics.log_fields(event="e\nx", path="/tmp/a\nFORGED"))
            return rec

        rendered = formatter.format(record("slot %s (%s)", ("/tmp/x\nFORGED", "bad\r\nFORGED2")))
        assert "\nFORGED" not in rendered
        assert rendered.count("\n") == 0
        assert 'event="e\\nx"' in rendered


# ── Export command (actual CLI) ───────────────────────────────────


@pytest.mark.skipif(not HAS_DB, reason="no coverage documents")
class TestExportCommand:
    """Test the actual `export` CLI command output."""

    def test_export_json_format(self) -> None:
        result = runner.invoke(app, ["export", "--format", "json"])
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert isinstance(data["items"], list)
        # `len(items) > 0` is satisfied by an export that dropped every target
        # but one. The synthetic DB has exactly one, with two sections.
        assert data["total"] == 1
        assert len(data["items"]) == 1
        row = data["items"][0]
        assert "target" in row
        assert "sections" in row
        assert set(row["sections"]) == {".text", ".data"}
        assert row["sections"][".text"]["total_cells"] == 8

    def test_export_json_flag_matches_the_format_it_shorthands(self) -> None:
        """`--json` is the spelling stats/check/config take; it must be the
        same export, not a second path that can drift from --format json."""
        flagged = runner.invoke(app, ["export", "--json"])
        spelled = runner.invoke(app, ["export", "--format", "json"])
        assert flagged.exit_code == 0
        assert json.loads(flagged.output) == json.loads(spelled.output)

    def test_export_json_flag_with_another_format_is_a_usage_error(self) -> None:
        """Two flags asking for two formats has no winner worth guessing."""
        result = runner.invoke(app, ["export", "--json", "--format", "csv"])
        assert result.exit_code == 2
        assert "--format csv" in result.output

    def test_export_global_output_with_another_format_is_a_usage_error(self) -> None:
        """`-o json` beside `--format csv` named two formats for one stdout.

        The envelope rode the group choice while the rows rode --format,
        so a script parsing stdout as JSON read CSV. The refusal carries
        the envelope `-o json` named.
        """
        result = runner.invoke(app, ["-o", "json", "export", "--format", "csv"])
        assert result.exit_code == 2
        assert "--format csv" in result.stderr
        assert _error_body(result)["kind"] == "usage"
        assert result.stdout == ""

    def test_export_text_output_suppresses_the_json_envelope(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """`-o text` wins over `--format json` for the envelope only.

        The rows stay JSON (the format named), but the missing-project
        refusal reads as prose: an envelope beside an explicit text
        choice is the mix-up -o text exists to prevent.
        """
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(tmp_path / "db"))
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(app, ["-o", "text", "export", "--format", "json"])
        assert result.exit_code == 1
        assert result.stdout == ""
        assert "coverage not found" in result.stderr
        with pytest.raises((json.JSONDecodeError, KeyError)):
            _error_body(result)

    def test_export_csv_format(self) -> None:
        from recoverage.reporting import CSV_HEADER

        result = runner.invoke(app, ["export", "--format", "csv"])
        assert result.exit_code == 0
        reader = csv.reader(io.StringIO(result.output))
        rows = list(reader)
        # header + one row per section: the fixture has two, so `>= 2` is
        # satisfied by an export that emitted a single section.
        assert len(rows) == 3
        header = rows[0]
        assert header == list(CSV_HEADER), (
            f"CSV header drifted from reporting.CSV_HEADER: {header!r} vs {CSV_HEADER!r}"
        )
        assert {r[header.index("section")] for r in rows[1:]} == {".text", ".data"}
        assert all(r[header.index("target")] == "FAKEDLL" for r in rows[1:]), rows[1:]
        assert all(len(r) == len(header) for r in rows), rows

    def test_export_md_format(self) -> None:
        result = runner.invoke(app, ["export", "--format", "md"])
        assert result.exit_code == 0
        lines = [line for line in result.output.splitlines() if line.strip()]
        header = next(line for line in lines if line.startswith("| Section |"))
        assert header == "| Section | Size | Cells | EXACT | RELOC | NEAR | STUB | Coverage |", (
            f"Markdown header drifted: {header!r}"
        )
        separator = lines[lines.index(header) + 1]
        assert separator == "|---------|-----:|------:|------:|------:|-----:|-----:|---------:|", (
            f"Markdown separator drifted: {separator!r}"
        )
        sections = [line.split("|")[1].strip() for line in lines if line.startswith("| .")]
        assert sections == [".text", ".data"], f"Markdown sections wrong: {sections!r}"

    def test_export_md_column_counts_match_header(self) -> None:
        """Every Markdown data row must have as many cells as the header."""
        result = runner.invoke(app, ["export", "--format", "md"])
        assert result.exit_code == 0
        header = next(line for line in result.output.splitlines() if line.startswith("| Section |"))
        expected = header.count("|")
        data_rows = [
            line for line in result.output.splitlines() if line.startswith("|") and " B |" in line
        ]
        assert data_rows, "Markdown export produced no section rows"
        for row in data_rows:
            assert row.count("|") == expected, f"ragged Markdown row: {row}"

    def test_export_md_table_columns_line_up(self) -> None:
        """Header, separator, and body rows must carry the same cell count.

        The md export once emitted 8 header cells, a 9-cell separator, and 11
        body values (Exact/Reloc/Near duplicated), so no renderer could line the
        table up.
        """
        result = runner.invoke(app, ["export", "--format", "md"])
        assert result.exit_code == 0
        table_rows = [ln.strip() for ln in result.output.splitlines() if ln.strip().startswith("|")]
        assert table_rows, "no markdown table rows in md export"
        widths = {len(ln.strip("|").split("|")) for ln in table_rows}
        assert len(widths) == 1, f"ragged markdown table: column counts {sorted(widths)}"

    def test_export_csv_roundtrip(self) -> None:
        """CSV output should parse back correctly with Python's csv module."""
        result = runner.invoke(app, ["export", "--format", "csv"])
        assert result.exit_code == 0
        reader = csv.reader(io.StringIO(result.output))
        rows = list(reader)
        # Every row should have the same number of columns as the header
        header_len = len(rows[0])
        for i, row in enumerate(rows[1:], 1):
            assert len(row) == header_len, f"Row {i} has {len(row)} cols, expected {header_len}"

    def test_export_csv_lf_terminators(self) -> None:
        """The csv writer must emit bare \\n, never its default \\r\\n.

        The default lineterminator ("\\r\\n") gets translated a second time by
        Windows' text-mode stdout, corrupting every row to \\r\\r\\n.  Bare \\n
        means each platform performs exactly one newline translation (CRLF on
        Windows, LF unchanged on POSIX).
        """
        result = runner.invoke(app, ["export", "--format", "csv"])
        assert result.exit_code == 0
        assert "\n" in result.output
        if os.linesep == "\n":
            assert "\r" not in result.output
        else:
            # The captured stream is text mode with universal newlines, so the
            # bare \n is translated once on the way out.  Two translations
            # (the default "\r\n" terminator plus that one) show as "\r\r\n".
            assert "\r\r\n" not in result.output


# ── Stats command ─────────────────────────────────────────────────


@pytest.mark.skipif(not HAS_DB, reason="no coverage documents")
class TestStatsCommand:
    def test_stats_runs(self) -> None:
        """The table is the deliverable, so read it: exit code 0 says only
        that nothing raised. The synthetic coverage seeds FAKEDLL with 3
        functions and two sections, and `.text` has 112 covered bytes out of
        its declared 4096 bytes (the cells describe only its first 128).

        The function line is derived now, not read from a stored summary blob:
        rebrew counts a function matched when it is byte-identical, so _func_a
        (EXACT) and _func_b (RELOC) are 2 of the 3, and only _func_c (STUB) is
        not.  The SQLite fixture hand-wrote a summary without the
        matchedFunctions key, so the CLI's default of 0 stood in for it.
        """
        result = runner.invoke(app, ["stats"])
        assert result.exit_code == 0
        out = result.output
        assert "FAKEDLL" in out
        assert "Functions: 2 of 3 matched" in out
        assert ".text" in out and ".data" in out
        assert "2.7%" in out

    def test_stats_speaks_the_dashboards_vocabulary(self) -> None:
        """The verdict tokens head their columns and the sections keep load order.

        The table called NEAR "Match", a word no other surface uses, and listed
        the sections alphabetically, `.bss` first and `.text` last, while the
        dashboard's tabs and the document itself lead with `.text`.
        """
        out = runner.invoke(app, ["stats"]).output
        header = next(line for line in out.splitlines() if "Section" in line)
        assert header.split() == [
            "Section",
            "Size",
            "Cells",
            "EXACT",
            "RELOC",
            "NEAR",
            "STUB",
            "Coverage",
        ]
        assert out.index(".text") < out.index(".data")

    def test_export_md_matches_the_table(self) -> None:
        """The Markdown export heads and orders its rows like `stats` does,
        and right-aligns the figures the way the table prints them."""
        lines = runner.invoke(app, ["export", "--format", "md"]).output.splitlines()
        assert "| Section | Size | Cells | EXACT | RELOC | NEAR | STUB | Coverage |" in lines
        assert "|---------|-----:|------:|------:|------:|-----:|-----:|---------:|" in lines
        rows = [line for line in lines if line.startswith("| .")]
        assert [row.split("|")[1].strip() for row in rows] == [".text", ".data"]

    def test_stats_with_nonexistent_target(self) -> None:
        result = runner.invoke(app, ["stats", "--target", "NONEXISTENT_TARGET_XYZ"])
        # A typo'd target must fail loudly — silently printing an empty table
        # lets automation gate on fabricated zero-coverage data.
        assert result.exit_code == 1
        assert "not found" in result.output or "not found" in result.stderr_bytes.decode()


# ── Regen command ─────────────────────────────────────────────────


class TestRegenCommand:
    """`regen`'s stdout is empty, because its exit code is the report.

    The command documents that it writes nothing to stdout so a caller reads
    the outcome from the exit code, and rebrew itself writes documents rather
    than a report a script can parse. Progress and the completion line are
    status, and status is what stderr carries everywhere else in this CLI.
    """

    @pytest.mark.parametrize("written", [True, False])
    def test_nothing_reaches_stdout(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, written: bool
    ) -> None:
        from recoverage import regen

        documents = [tmp_path / "db" / "coverage-T.toml"] if written else []
        monkeypatch.setattr(regen, "run_regen", lambda root: documents)
        result = runner.invoke(app, ["regen"])
        assert result.exit_code == 0
        assert result.stdout_bytes == b""
        err = result.stderr_bytes.decode()
        assert "Refreshing live coverage" in err
        assert "Done" in err


# ── Check command ─────────────────────────────────────────────────


#: Target id every throwaway document below writes, which is the id the
#: assertions that read them name.
FIXTURE_TARGET = "T"


def _coverage_dir(tmp_path: Path, *parts: str) -> Path:
    """A created directory a throwaway coverage document can be written into."""
    directory = coverage_dir(tmp_path, *parts)
    directory.mkdir(parents=True)
    return directory


def _write_sections(
    directory: Path,
    sections: list[str],
    cells: list[tuple[str, int, int, str]],
) -> Path:
    """Write one coverage document: sections hold at least 100 bytes and every cell.

    The document-era replacement for the throwaway SQLite database: the CLI
    reads rebrew's ``coverage-*.toml`` now, so a test-local fixture is a
    directory of documents rather than a scratch ``coverage.db``.  *directory*
    comes from :func:`_coverage_dir`, and the caller points the CLI at it with
    ``monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))``.
    """
    definitions: dict[str, dict[str, Any]] = {
        name: {"size": 100, "unitBytes": 16, "columns": 8, "cells": []} for name in sections
    }
    for section, start, end, state in cells:
        definitions[section]["cells"].append(cell(start, end, state))
        definitions[section]["size"] = max(definitions[section]["size"], end)
    return write_coverage(directory, FIXTURE_TARGET, definitions)


@pytest.mark.skipif(not HAS_DB, reason="no coverage documents")
class TestCheckCommand:
    def test_check_verdict_cannot_forge_a_pass_line(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A section name out of a hostile document carries a newline and a
        carriage return: the verdict line sanitizes document values through
        terminal_safe (as the stats table does), so the forged PASS line
        and the line-overwriting CR reach the output only as escapes, and
        the real FAIL is the one verdict line printed."""
        hostile = ".text\nPASS: GAME .text coverage 100.0%\rFAIL overwritten"
        near = _coverage_dir(tmp_path, "hostile")
        _write_sections(near, [hostile], [(hostile, 0, 875, "exact"), (hostile, 875, 1000, "none")])
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(near))
        result = runner.invoke(app, ["check", "--min-coverage", "100"])
        assert result.exit_code == 1
        lines = [line for line in result.output.splitlines() if line.strip()]
        assert len(lines) == 1, result.output
        assert lines[0].startswith("FAIL:")
        assert "\\x0aPASS:" in lines[0]
        assert "\\x0dFAIL overwritten" in lines[0]
        assert "\r" not in result.output

    def test_check_with_zero_threshold(self) -> None:
        """0% threshold should always pass."""
        result = runner.invoke(app, ["check", "--min-coverage", "0"])
        assert result.exit_code == 0
        assert "PASS" in result.output

    def test_check_json_output(self) -> None:
        """--json emits a pure JSON verdict (no text mixed into stdout)."""
        result = runner.invoke(app, ["check", "--min-coverage", "0", "--json"])
        assert result.exit_code == 0
        payload = json.loads(result.output)
        assert payload["passed"] is True
        assert payload["min_coverage"] == 0.0
        # A gate that checked nothing passes vacuously: `all(...)` over an
        # empty results list is True, so require the synthetic sections
        # (`.text`, `.data`) each carry a verdict before the per-row check.
        assert {r["section"] for r in payload["results"]} == {".text", ".data"}, payload
        assert all("status" in r for r in payload["results"])

    def test_check_with_100_threshold(self) -> None:
        """100% threshold must fail the synthetic DB deterministically:
        .text has 112/4096 covered bytes and .data has 16/1024, so
        the gate exits 1 with two FAIL verdicts — the CI consumer's
        real contract (the old assertion accepted any exit in (0, 1))."""
        result = runner.invoke(app, ["check", "--min-coverage", "100", "--json"])
        assert result.exit_code == 1
        payload = json.loads(result.output)
        assert payload["passed"] is False
        by_section = {r["section"]: r for r in payload["results"]}
        assert by_section[".text"]["status"] == "FAIL"
        assert by_section[".text"]["coverage_pct"] == 2.73
        assert by_section[".data"]["status"] == "FAIL"

    def test_check_gate_compares_unrounded_ratio(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The gate decides on the RAW byte ratio, not the 2dp-rounded
        coverage_pct: 999997/1000000 bytes is truly 99.9997% covered even
        though _section_stats stores it as 100.0, so --min-coverage 100 must
        FAIL — and a ratio exactly at the threshold still PASSes."""
        near = _coverage_dir(tmp_path, "near")
        _write_sections(
            near,
            [".text"],
            [(".text", 0, 999_997, "exact"), (".text", 999_997, 1_000_000, "none")],
        )
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(near))
        result = runner.invoke(app, ["check", "--min-coverage", "100", "--json"])
        assert result.exit_code == 1
        payload = json.loads(result.output)
        assert payload["passed"] is False
        # The quoted figure is floored, so a verdict cannot report 100.0% for a
        # section with three bytes still uncovered.  It is the same number
        # /stats serves for that section (reporting.coverage_pct).
        assert payload["results"][0]["coverage_pct"] == 99.99

        exact = _coverage_dir(tmp_path, "exact")
        _write_sections(
            exact,
            [".text"],
            [(".text", 0, 875, "exact"), (".text", 875, 1_000, "none")],
        )
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(exact))
        result = runner.invoke(app, ["check", "--min-coverage", "87.5", "--json"])
        assert result.exit_code == 0
        payload = json.loads(result.output)
        assert payload["passed"] is True

    def test_check_gate_exact_boundary_does_not_fail_on_float_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """23 of 100 bytes is 23% in decimal, but ``23/100*100`` is
        22.999999999999996 in binary: a bare ``pct >= min_coverage`` fails a
        gate the section meets exactly, quoting ``coverage 23.00% < 23.00%``.
        The verdict must cross-multiply in integers (or clean the float), so
        the exact boundary PASSes and one byte short of it FAILs.
        """
        # `_write_sections` floors the section size at 100, so the ratio is
        # 23/100; the exact-boundary case is 23.0% against a 23 gate, which
        # `23/100*100 == 22.999999999999996` in binary fails on a bare `>=`.
        boundary = _coverage_dir(tmp_path, "boundary")
        _write_sections(
            boundary,
            [".text"],
            [(".text", 0, 23, "exact"), (".text", 23, 100, "none")],
        )
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(boundary))
        result = runner.invoke(app, ["check", "--min-coverage", "23", "--json"])
        assert result.exit_code == 0, result.output
        payload = json.loads(result.output)
        assert payload["passed"] is True
        assert payload["results"][0]["status"] == "PASS"
        assert payload["results"][0]["coverage_pct"] == 23.0

        short = _coverage_dir(tmp_path, "short")
        _write_sections(
            short,
            [".text"],
            [(".text", 0, 22, "exact"), (".text", 22, 100, "none")],
        )
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(short))
        result = runner.invoke(app, ["check", "--min-coverage", "23", "--json"])
        assert result.exit_code == 1, result.output
        payload = json.loads(result.output)
        assert payload["passed"] is False
        assert payload["results"][0]["status"] == "FAIL"
        assert payload["results"][0]["coverage_pct"] == 22.0

    def test_check_out_of_range_json_emits_error_object(self) -> None:
        """--json with an out-of-range threshold must still emit a parseable
        JSON error (not the human-readable stderr path) before exiting 2."""
        result = runner.invoke(app, ["check", "--min-coverage", "150", "--json"])
        assert result.exit_code == 2
        error = _error_body(result)
        assert error["message"]
        assert error["kind"] == "usage"
        assert result.stdout == ""

    def test_check_min_coverage_out_of_range(self) -> None:
        """--min-coverage outside [0, 100] must be rejected, not silently
        always-pass (negative) or always-fail (over 100)."""
        for bad in ("-5", "150"):
            result = runner.invoke(app, ["check", "--min-coverage", bad])
            # Our explicit range validation → exit 2 with a clear message,
            # the same usage-error code a non-numeric value gets.
            assert result.exit_code == 2
            assert (
                "min-coverage" in result.output.lower()
                or "min-coverage" in (result.stderr_bytes or b"").decode().lower()
            )
        # Non-numeric input is a Typer parse error (exit 2) — also rejected.
        result = runner.invoke(app, ["check", "--min-coverage", "abc"])
        assert result.exit_code == 2

    def test_check_min_coverage_wider_than_a_float_is_a_usage_error(self) -> None:
        """A gate wider than a float is usage-error 2, not a traceback.

        Building the threshold from integers overflows ``float()`` on a long
        digit run, so the parse must refuse it the way it refuses any other
        unusable spelling rather than letting the OverflowError escape as a
        traceback (exit 1) instead of the usage-error the caller reports.
        """
        result = runner.invoke(app, ["check", "--min-coverage", "1" * 400])
        assert result.exit_code == 2, (result.output, result.exception)
        assert result.exception is None or isinstance(result.exception, SystemExit)
        assert (
            "min-coverage" in result.output.lower()
            or "min-coverage" in (result.stderr_bytes or b"").decode().lower()
        )

    def test_check_nonexistent_section(self) -> None:
        """A --section matching nothing is an error, not a gate failure: exit 1
        alone would also accept a genuine coverage failure, so the message and
        the empty verdict list are what this test pins."""
        result = runner.invoke(
            app, ["check", "--min-coverage", "50", "--section", "NONEXISTENT", "--json"]
        )
        assert result.exit_code == 1
        # stdout is the one verdict document; the SKIP note and the error
        # envelope are stderr lines, the envelope last.
        payload = json.loads(result.stdout)
        assert "results" in payload and payload["results"] == []
        assert payload["skipped_targets"]
        lines = result.stderr.splitlines()
        assert any("has no section NONEXISTENT" in line for line in lines)
        error = json.loads(lines[-1])
        assert error["error"]["message"] == "no sections matched; nothing was checked"
        assert error["error"]["kind"] == "failure"
        assert "results" not in error

    def test_check_skips_untracked_sections(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Sections whose cells are all 'none' carry no coverage signal and
        must not fail the gate; explicitly gating one must fail loudly."""
        directory = _coverage_dir(tmp_path)
        _write_sections(
            directory,
            [".text", ".data"],
            [(".text", 0, 50, "exact"), (".text", 50, 100, "none"), (".data", 0, 100, "none")],
        )

        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))
        # Untracked .data must be skipped; .text (50%) is still evaluated.
        result = runner.invoke(app, ["check", "--min-coverage", "50"])
        assert result.exit_code == 0
        assert "SKIP" in result.output
        assert "no tracked cells" in result.output
        assert "PASS" in result.output
        # Explicitly gating the untracked section must fail loudly.
        result = runner.invoke(app, ["check", "--min-coverage", "50", "--section", ".data"])
        assert result.exit_code == 1
        assert "no tracked cells" in result.output
        # A project with nothing tracked must not pass vacuously.
        untracked = _coverage_dir(tmp_path, "untracked")
        _write_sections(untracked, [".text"], [(".text", 0, 100, "none")])

        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(untracked))
        result = runner.invoke(app, ["check", "--min-coverage", "0"])
        assert result.exit_code == 1
        assert "nothing was checked" in result.output

    def test_a_float_undershot_percent_quotes_the_served_figure(self) -> None:
        """29 of 100 quotes 29.00%, not the 28.99% ``29/100*100`` undershoots to.

        The gate's shown percent came from ``floor_pct(covered/total*100, ...)``
        — a binary-float division first — while ``/stats`` serves the exact
        integer fold, so the same counts read 28.99% in the verdict and 29.0%
        on the dashboard, and a 29.0% gate failed the section it met exactly.
        """
        from recoverage.reporting import gate

        stats = [("t", {"sections": {".text": {"covered_bytes": 29, "total_bytes": 100}}})]
        [verdict] = gate(stats, min_coverage=29.0).verdicts
        assert verdict.status == "PASS"
        assert verdict.human == "coverage 29.00% >= 29.00%"
        assert verdict.document()["coverage_pct"] == 29.0

    def test_a_finer_threshold_quotes_both_figures_at_its_precision(self) -> None:
        """A 57.579% gate met exactly must not read ``57.57% >= 57.58%``.

        ``%.2f`` rounded the threshold up to 57.58 beside the floored
        57.57 the section meets, and rounded 57.565 down to the 57.56 a
        missing section quotes — either verdict read as its own
        negation.  A threshold finer than 2dp quotes its exact decimal
        and the coverage figure widens to the same places, floored.
        """
        from recoverage.reporting import gate

        def verdict(covered: int, threshold: float) -> Any:
            stats = [
                (
                    "t",
                    {
                        "sections": {
                            ".text": {
                                "covered_bytes": covered,
                                "total_bytes": 100_000,
                            }
                        }
                    },
                )
            ]
            [result] = gate(stats, min_coverage=threshold).verdicts
            return result

        assert verdict(57_579, 57.579).human == "coverage 57.579% >= 57.579%"
        assert verdict(57_564, 57.565).human == "coverage 57.564% < 57.565%"
        assert verdict(57_565, 57.567).human == "coverage 57.565% < 57.567%"

    @pytest.mark.parametrize(
        "covered",
        [float("inf"), float("nan"), "50", True, 50.9, -5],
    )
    def test_a_non_count_covered_reads_as_untracked_not_a_crash(self, covered: Any) -> None:
        """A covered count that is not an exact byte count carries no signal.

        ``int(inf)`` raised ``OverflowError`` and ``int(nan)`` ``ValueError``
        out of the gate, a string raised on ``<=``, a fractional float was
        truncated (50.9 decided against a 50.9% threshold with both sides
        quoting 50.90%), and ``True`` counted as one byte.  Each now reads
        as no tracked bytes: a SKIP verdict and a gate that does not pass.
        """
        from recoverage.reporting import gate

        stats = [("t", {"sections": {".text": {"covered_bytes": covered, "total_bytes": 100}}})]
        outcome = gate(stats, min_coverage=50.0)
        [verdict] = outcome.verdicts
        assert verdict.status == "SKIP"
        assert outcome.passed is False
        assert outcome.reason == "no tracked sections; nothing was checked"

    def test_a_covered_count_past_the_total_reads_as_no_signal(self) -> None:
        """150 covered of 100 total cannot quote 150.00% beside a PASS.

        Covered bytes are a subset of the section's bytes, so a pair with
        covered > total is a corrupt count no document produces.  Unguarded
        it passed a 100% gate quoting 150.00% — work never done deciding a
        verdict.  It now reads as no tracked bytes, like a non-count: a
        sole such section fails the gate with nothing checked, and beside a
        valid section the verdicts stay within 100%.
        """
        from recoverage.reporting import gate

        corrupt = {"covered_bytes": 150, "total_bytes": 100}
        for threshold in (60.0, 100.0):
            outcome = gate([("t", {"sections": {".text": corrupt}})], min_coverage=threshold)
            [verdict] = outcome.verdicts
            assert verdict.status == "SKIP"
            assert outcome.passed is False
            assert outcome.reason == "no tracked sections; nothing was checked"
            assert "150.00%" not in verdict.human

        mixed = gate(
            [
                (
                    "t",
                    {
                        "sections": {
                            ".text": {"covered_bytes": 60, "total_bytes": 100},
                            ".rdata": corrupt,
                        }
                    },
                )
            ],
            min_coverage=60.0,
        )
        assert [v.status for v in mixed.verdicts] == ["PASS", "SKIP"]
        assert all("150.00%" not in v.human for v in mixed.verdicts)

    def test_a_negative_total_reads_as_untracked_not_a_contradictory_fail(self) -> None:
        """A negative denominator has no ratio, whatever covered says.

        ``total_bytes`` is the denominator the verdict divides by, but
        untracked keyed on ``covered`` alone in the default metric, so
        5 of -100 reached the comparison, met nothing (``total > 0`` is
        false), and quoted "coverage 0.00% < 0.00%" against a 0
        threshold — a FAIL line contradicting itself.  In the verified
        metric a negative covered count likewise compared against the
        threshold instead of reading as no signal.
        """
        from recoverage.reporting import gate

        stats = [("t", {"sections": {".text": {"covered_bytes": 5, "total_bytes": -100}}})]
        outcome = gate(stats, min_coverage=0.0)
        [verdict] = outcome.verdicts
        assert verdict.status == "SKIP"
        assert outcome.passed is False
        assert outcome.reason == "no tracked sections; nothing was checked"

        verified = [("t", {"sections": {".text": {"verified_bytes": -5, "total_bytes": 100}}})]
        outcome = gate(
            verified, min_coverage=0.0, covered_key="verified_bytes", zero_is_untracked=False
        )
        [verdict] = outcome.verdicts
        assert verdict.status == "SKIP"
        assert outcome.passed is False

    def test_a_whole_number_float_count_is_a_count(self) -> None:
        """``50.0`` — the JSON spelling of a count — gates as 50 bytes."""
        from recoverage.reporting import gate

        stats = [("t", {"sections": {".text": {"covered_bytes": 50.0, "total_bytes": 100.0}}})]
        outcome = gate(stats, min_coverage=50.0)
        assert outcome.passed is True
        [verdict] = outcome.verdicts
        assert verdict.human == "coverage 50.00% >= 50.00%"

    def test_the_verdict_quotes_the_counts(self) -> None:
        """The quoted figure is the counts' own fold, decided and shown alike."""
        from recoverage.reporting import section_verdict

        verdict = section_verdict(
            False, False, 50.0, target="t", section=".text", covered=50, total=100
        )
        assert verdict.status == "PASS"
        assert verdict.human == "coverage 50.00% >= 50.00%"
        assert verdict.document()["coverage_pct"] == 50.0

    def test_verdict_status_is_the_closed_gate_vocabulary(self) -> None:
        """``Verdict.status`` is a StrEnum over exactly PASS/FAIL/SKIP.

        The constructors, the ``gate`` FAIL compare and the ``check``
        colour map once agreed on three bare literals by memory: a
        fourth outcome added at one site would KeyError the colour map
        and silently pass the compares that read the others.  Pinning
        the members, their served spellings and the colour map's keys
        keeps the set one definition: ``document()`` still serialises
        the plain word, and every member has a colour.
        """
        import json

        from recoverage.cli import _VERDICT_COLORS
        from recoverage.reporting import VerdictStatus, gate

        assert set(VerdictStatus.__members__) == {"PASS", "FAIL", "SKIP"}
        assert {member.value for member in VerdictStatus} == {"PASS", "FAIL", "SKIP"}
        assert set(_VERDICT_COLORS) == set(VerdictStatus)
        stats = [("t", {"sections": {".text": {"covered_bytes": 50, "total_bytes": 100}}})]
        [verdict] = gate(stats, min_coverage=50.0).verdicts
        assert verdict.status is VerdictStatus.PASS
        assert json.loads(json.dumps(verdict.document()))["status"] == "PASS"

    def test_a_non_finite_threshold_fails_and_names_itself(self) -> None:
        """NaN/inf thresholds meet nothing, and the line quotes them as given.

        The old spelling answered the same decision but printed
        ``< nan%``/``< inf%`` from the raw float; flooring the threshold
        for display (the coverage figure's treatment) would instead have
        quoted some of these as 0.00%.
        """
        from recoverage.reporting import gate

        stats = [("t", {"sections": {".text": {"covered_bytes": 50, "total_bytes": 100}}})]
        for threshold, shown in [(float("nan"), "nan%"), (float("inf"), "inf%")]:
            outcome = gate(stats, min_coverage=threshold)
            [verdict] = outcome.verdicts
            assert verdict.status == "FAIL"
            assert verdict.human == f"coverage 50.00% < {shown}"
            assert outcome.passed is False

    def test_an_nfd_section_request_gates_the_stored_section(self) -> None:
        """The section join is NFC, in both directions.

        A macOS-side caller spells the name decomposed (NFD) while the
        document carries NFC — and the reverse.  Byte equality skipped
        the target whole ("no sections matched"), reporting a section
        that is there as never checked, ahead of its own verdict.
        Case remains significant, as ``server.section_key`` spells it.
        """
        import unicodedata as _ud

        from recoverage.reporting import gate

        row = {"covered_bytes": 90, "total_bytes": 100}
        composed = _ud.normalize("NFC", "café")
        decomposed = _ud.normalize("NFD", composed)
        for stored, requested in ((composed, decomposed), (decomposed, composed)):
            outcome = gate(
                [("t", {"sections": {stored: row}})], min_coverage=80.0, section=requested
            )
            assert outcome.passed is True
            assert outcome.skipped_targets == ()
            [verdict] = outcome.verdicts
            assert verdict.status == "PASS"
            assert verdict.section == stored
        # A case variant is a different section, not a spelling of it.
        outcome = gate(
            [("t", {"sections": {composed: row}})],
            min_coverage=80.0,
            section=composed.upper(),
        )
        assert outcome.verdicts == ()
        assert outcome.skipped_targets == ("t",)

    def test_the_markdown_verified_percent_floors_like_coverage(self) -> None:
        """99.999 verified percent prints 99.99%, never the rounded-up 100.00%.

        The identified column floors through ``pct_1dp`` while the verified
        column formatted the raw value with ``%.2f``, which rounds UP: a
        section one verified byte short of complete read as complete in
        the verified column of the same row.  A non-finite or text
        verified percent likewise reads 0.00% rather than printing
        ``inf%`` or raising out of the format.
        """
        from recoverage.reporting import markdown_text

        def row(verified_pct: Any) -> str:
            sec: dict[str, Any] = {
                "size_bytes": 100,
                "total_cells": 10,
                "exact": 1,
                "reloc": 0,
                "near_match": 0,
                "stub": 0,
                "coverage_pct": 50.0,
                "verified_bytes": 1,
                "verified_pct": verified_pct,
            }
            text = markdown_text([{"target": "T", "sections": {".text": sec}}])
            return next(line for line in text.splitlines() if line.startswith("| .text"))

        assert row(99.999).endswith("99.99% |")
        assert row(float("inf")).endswith("0.00% |")
        assert row("50").endswith("0.00% |")

    def test_markdown_escapes_link_and_html_metacharacters(self) -> None:
        """A hostile target/section name stays text in the Markdown export.

        ``md_safe`` escaped only backslash, pipe and line breaks, so
        ``[x](javascript:...)``, ``![x](https://evil)`` and ``<script>``
        survived verbatim into the export and became a live link, image
        or raw HTML element in a Markdown viewer.  The delimiters now
        escape; an ordinary section name is untouched.
        """
        from recoverage.reporting import md_safe

        assert md_safe("[x](javascript:alert(1))") == "\\[x\\]\\(javascript:alert\\(1\\)\\)"
        assert md_safe("![x](https://evil/leak)") == "!\\[x\\]\\(https://evil/leak\\)"
        assert md_safe("<script>alert(1)</script>") == "\\<script\\>alert\\(1\\)\\</script\\>"
        assert md_safe("# heading") == "\\# heading"
        assert md_safe(".text") == ".text"
        assert md_safe("a|b\\c") == "a\\|b\\\\c"

    def test_coverage_pct_answers_zero_for_a_value_with_no_number_spelling(self) -> None:
        """Text/None counts read as no coverage, never as a crash.

        ``coverage_pct``'s non-int arm called ``floor_pct`` bare, whose
        ``math.isfinite`` raises ``TypeError`` on text — while ``pct_1dp``
        and the verified-percent arm above already collapsed the same
        values to 0.0.  One hostile count crashed the helper every
        surface shares instead of reading as no coverage on all of them.
        """
        from recoverage.reporting import coverage_pct

        assert coverage_pct("50", 100) == 0.0  # type: ignore[arg-type]
        assert coverage_pct(50, None) == 0.0  # type: ignore[arg-type]
        assert coverage_pct(50, 100) == 50.0

    def test_export_format_is_one_vocabulary(self) -> None:
        """The CLI option and the render/ops path spell the format set once.

        ``cli.ExportFormat`` (the ``--format`` option) and
        ``reporting.EXPORT_FORMATS`` / ``render_export`` /
        ``CONTENT_TYPES`` (the ops export gate) once held the same three
        words as two independent literals: a format added to one surface
        was accepted there and refused, or served with no media type,
        on the other, with no test joining them.  The class is defined
        once in ``reporting`` and re-exported from ``cli`` (the public
        surface baseline names it there), ``EXPORT_FORMATS`` derives
        from it, and ``CONTENT_TYPES`` keys exactly its members.
        """
        from recoverage import cli, reporting
        from recoverage.reporting import CONTENT_TYPES, EXPORT_FORMATS, ExportFormat

        assert cli.ExportFormat is ExportFormat
        assert tuple(ExportFormat) == EXPORT_FORMATS
        assert {member.value for member in ExportFormat} == {"json", "csv", "md"}
        assert set(CONTENT_TYPES) == {member.value for member in ExportFormat}
        stats = [{"target": "T", "sections": {".text": {"coverage_pct": 50.0}}}]
        for fmt in EXPORT_FORMATS:
            assert reporting.render_export(fmt, stats)
            assert reporting.render_export(fmt.value, stats)

    def test_the_json_export_refuses_a_non_finite_figure(self) -> None:
        """``export --format json`` never writes the ``Infinity`` token.

        ``json.dumps`` spells a non-finite float ``NaN``/``Infinity``
        anyway, which no parser outside Python accepts, so one such
        figure in a stats dict shipped an export its reader rejects
        outright.  The export now refuses (``allow_nan=False``) instead.
        """
        from recoverage.reporting import render_export

        stats = [{"target": "T", "sections": {".text": {"coverage_pct": float("inf")}}}]
        with pytest.raises(ValueError, match="not JSON compliant"):
            render_export("json", stats)
        ok = [{"target": "T", "sections": {".text": {"coverage_pct": 50.0}}}]
        assert (
            json.loads(render_export("json", ok))["items"][0]["sections"][".text"]["coverage_pct"]
            == 50.0
        )

    def test_the_csv_export_floors_a_non_finite_percent_like_markdown(self) -> None:
        """``export --format csv`` never writes ``inf``/``nan`` for a percent.

        JSON refuses a non-finite figure outright and Markdown floors it
        through ``pct_1dp`` to 0.0, but the CSV cell carried the raw value:
        one hostile stats dict wrote ``inf`` into a column every downstream
        parser reads as a number.  The cell takes the same ``_floor2``
        collapse, so a finite 2dp figure is unchanged and a non-finite or
        text one reads as no coverage.
        """
        from recoverage.reporting import csv_text

        def last_cell(coverage_pct_value: Any, verified_pct_value: Any = None) -> str:
            sec: dict[str, Any] = {
                "size_bytes": 100,
                "total_cells": 1,
                "exact": 1,
                "reloc": 0,
                "near_match": 0,
                "stub": 0,
                "coverage_pct": coverage_pct_value,
            }
            if verified_pct_value is not None:
                sec.update(verified_bytes=1, verified_pct=verified_pct_value)
            rows = list(
                csv.reader(io.StringIO(csv_text([{"target": "T", "sections": {".text": sec}}])))
            )
            return rows[-1][-1]

        assert last_cell(99.99) == "99.99"
        assert last_cell(99.999) == "99.99"
        assert last_cell(float("inf")) == "0.0"
        assert last_cell(float("nan")) == "0.0"
        assert last_cell("50") == "0.0"
        assert last_cell(50.0, 99.999) == "99.99"
        assert last_cell(50.0, float("inf")) == "0.0"

    def test_coverage_pct_caps_a_finite_overshoot_at_100(self) -> None:
        """150 covered of 100 total answers 100.0, not 150.0.

        The gate already reads covered-past-total as no signal, but the
        helper every surface shares passed a finite overshoot through at
        150.0 beside the sections that report it: a percentage of a
        section cannot exceed 100.  The ``10**6`` saturation sentinel for a
        ratio past float range is not a percentage any count pair names
        and keeps its pinned answer.
        """
        from decimal import Decimal
        from fractions import Fraction

        from recoverage.reporting import coverage_pct

        assert coverage_pct(150, 100) == 100.0
        assert coverage_pct(101, 100) == 100.0
        assert coverage_pct(100, 100) == 100.0
        assert coverage_pct(150.0, 100.0) == 100.0  # type: ignore[arg-type]
        assert coverage_pct(Decimal(150), 100) == 100.0  # type: ignore[arg-type]
        assert coverage_pct(Fraction(3, 2), 1) == 100.0  # type: ignore[arg-type]
        assert coverage_pct(10**400, 1) == 1000000.0
        # A finite overshoot at or past the sentinel's magnitude is still
        # an overshoot, not the overflow sentinel: 10001 of 1 floored to
        # 1000100.0 beside the 100.0 above, so only the sentinel itself
        # (the ratio past float range) keeps its pinned answer.
        assert coverage_pct(10001, 1) == 100.0
        assert coverage_pct(10**6, 1) == 100.0
        assert coverage_pct(10001.0, 1.0) == 100.0  # type: ignore[arg-type]
        assert coverage_pct(Decimal(10**6), 1) == 100.0  # type: ignore[arg-type]

    def test_pct_flooring_agrees_with_the_exact_repr_floor(self) -> None:
        """``pct_1dp``/``_floor2`` floor the exact repr rational, not the float.

        The binary fast lane is only sound inside its stated bound
        (percent range, ``<= 2`` decimals): above it the scaled product
        can sit a cent below a repr boundary the 1e-9 slack does not
        cover, and the exact arm must still answer.  Every 2dp spelling
        in 0..100 is its own ``_floor2`` and floors to the step below at
        1dp, which is the same question the lane answers per call.
        """
        from fractions import Fraction

        from recoverage.reporting import _floor2, pct_1dp

        def exact_floor(number: float, places: int) -> float:
            scale = 10**places
            scaled = Fraction(repr(number)) * scale + Fraction(1, 10**9)
            return float(scaled.numerator // scaled.denominator) / scale

        for cents in range(10001):
            value = cents / 100.0
            assert _floor2(value) == exact_floor(value, 2)
            assert pct_1dp(value) == exact_floor(value, 1)
        # Just past the lane's ceiling the exact arm answers, including
        # the magnitude where the binary product is a cent low.
        for value in (10000.01, 1234567890.1, 262144.22, 999999.99, 1e6):
            assert pct_1dp(value) == exact_floor(value, 1)
            assert _floor2(value) == exact_floor(value, 2)
        assert pct_1dp(99.99) == 99.9
        assert _floor2(99.99) == 99.99
        assert pct_1dp(0.29 * 100) == 29.0

    def test_floored_at_zero_places_keeps_the_integer_part(self) -> None:
        """``_floored_at(1, 2, 0)`` keeps the integer part.

        ``digits[:-0]`` is empty, so the generic spelling dropped the
        integer part at zero places (``.50``).  ``_threshold_text`` floors
        at 2dp today, but the helper's contract is any places.
        """
        from recoverage.reporting import _floored_at

        assert _floored_at(1, 2, 0) == "50"
        assert _floored_at(1, 3, 0) == "33"
        assert _floored_at(1, 2, 2) == "50.00"


# ── Export without DB ─────────────────────────────────────────────


class TestExportNoDb:
    def test_export_missing_db_exits(self, tmp_path, monkeypatch) -> None:
        """Running export from a directory without coverage.db should fail gracefully."""
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(tmp_path / "db"))
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(app, ["export", "--format", "json"])
        assert result.exit_code == 1, result.output
        assert "coverage not found" in (result.output + result.stderr), result.output
        assert "Traceback" not in (result.output + result.stderr), result.output


# ── Export CSV (exercises recoverage's CSV writer) ─────────────────


@pytest.mark.skipif(not HAS_DB, reason="no coverage documents")
class TestExportCsv:
    def test_csv_export_has_header_and_rows(self) -> None:
        """export --format csv must emit the header + one row per section."""
        result = runner.invoke(app, ["export", "--format", "csv"])
        assert result.exit_code == 0
        lines = [ln for ln in result.output.splitlines() if ln.strip()]
        assert lines, "CSV export produced no rows"
        header = lines[0].split(",")
        assert header[0] == "target"
        assert "section" in header
        assert "coverage_pct" in header

    def test_csv_export_target_not_found(self) -> None:
        result = runner.invoke(app, ["export", "--format", "csv", "--target", "BOGUS"])
        assert result.exit_code == 1
        assert "not found" in result.output or "not found" in (result.stderr_bytes or b"").decode()


class TestExportCsvFormulaInjection:
    """Section names originate in analyzed PE binaries — untrusted input.
    A crafted name must not survive export as a spreadsheet-executable
    formula (CWE-1236): cells starting with = + - @ | % and tab are
    apostrophe-prefixed (``reporting._CSV_FORMULA_PREFIXES``), as is a cell
    whose whitespace-stripped form starts with one of them."""

    def _export_rows(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, section: str
    ) -> list[list[str]]:
        """Export a one-section document as CSV; return the parsed rows."""
        directory = _coverage_dir(tmp_path)
        _write_sections(directory, [section], [(section, 0, 100, "exact")])
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))

        result = runner.invoke(app, ["export", "--format", "csv"])
        assert result.exit_code == 0
        return list(csv.reader(io.StringIO(result.output)))

    def test_formula_section_name_is_neutralized(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        evil = '=HYPERLINK("http://evil.example","pwned")'
        rows = self._export_rows(tmp_path, monkeypatch, evil)
        sec_col = rows[0].index("section")
        assert rows[1][sec_col] == "'" + evil

    # "|" and "%" are in _CSV_FORMULA_PREFIXES alongside the classic
    # four plus tab/CR: "|" opens an Excel DDE pipe and "%" feeds
    # percent-decoding parsers (reporting.py). They were absent here, so
    # dropping them from the tuple passed this class while the fuzz
    # campaign's csv_safe oracle (tests/test_fuzz.py) agreed tautologically.
    @pytest.mark.parametrize("prefix", ["=", "+", "-", "@", "|", "%", "\t", "\r"])
    def test_all_formula_leads_are_escaped(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, prefix: str
    ) -> None:
        rows = self._export_rows(tmp_path, monkeypatch, f"{prefix}evil")
        sec_col = rows[0].index("section")
        assert rows[1][sec_col] == f"'{prefix}evil"

    @pytest.mark.parametrize("lead", ["|", "%"])
    def test_stripped_formula_leads_are_escaped(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, lead: str
    ) -> None:
        # The stripped re-check lists | and % too (csv_safe's second arm):
        # a whitespace-prefixed "%evil" must not slip past the first arm.
        rows = self._export_rows(tmp_path, monkeypatch, f" {lead}evil")
        sec_col = rows[0].index("section")
        assert rows[1][sec_col] == f"' {lead}evil"

    @pytest.mark.parametrize("prefix", [" ", "  ", "\n", "\x0b", "\x0c"])
    def test_leading_whitespace_formula_leads_are_escaped(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, prefix: str
    ) -> None:
        rows = self._export_rows(tmp_path, monkeypatch, f"{prefix}=evil")
        sec_col = rows[0].index("section")
        assert rows[1][sec_col] == f"'{prefix}=evil"

    @pytest.mark.parametrize(
        "prefix",
        [
            "\x0b",  # VT: whitespace the four-char strip never removed
            "\x0c",  # FF
            "\x85",  # NEL
            "\u00a0",  # NBSP
            "\u2003",  # em space
            "\ufeff",  # BOM, skipped invisibly by parsers
            "\u200b",  # zero-width space
        ],
    )
    def test_unicode_whitespace_formula_leads_are_escaped(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, prefix: str
    ) -> None:
        rows = self._export_rows(tmp_path, monkeypatch, f"{prefix}=evil")
        sec_col = rows[0].index("section")
        assert rows[1][sec_col] == f"'{prefix}=evil"

    def test_normal_names_pass_through_untouched(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        rows = self._export_rows(tmp_path, monkeypatch, ".text")
        sec_col = rows[0].index("section")
        assert rows[1][sec_col] == ".text"


class TestExportCsvStdoutEncoding:
    """The export must write UTF-8 whatever stdout's locale encoding is.

    Section and target names come from analyzed PE binaries, so a non-ASCII
    one is ordinary input.  Under a locale that names a legacy 8-bit charset
    (LANG=en_US.ISO-8859-1) sys.stdout encodes with that codec, and the raw
    csv write raises UnicodeEncodeError part-way through the file, leaving
    the user's spreadsheet truncated mid-row.  Python coerces a bare
    ``LC_ALL=C`` to UTF-8, so the test forces the encoding instead.
    """

    class _FailingBuffer(io.RawIOBase):
        """A stdout buffer whose every write fails, as a full disk's does."""

        def writable(self) -> bool:
            return True

        def write(self, data: Any) -> int:
            raise OSError(28, "No space left on device")

    class _ClosedPipe(io.RawIOBase):
        """A stdout buffer whose reader hung up, as ``export | head`` does."""

        def writable(self) -> bool:
            return True

        def write(self, data: Any) -> int:
            raise BrokenPipeError(32, "Broken pipe")

    def _export_to_ascii_stdout(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, section: str
    ) -> bytes:
        """Export a one-section document with an ASCII stdout; return the raw bytes."""
        from recoverage.cli import ExportFormat, export

        directory = _coverage_dir(tmp_path)
        _write_sections(directory, [section], [(section, 0, 100, "exact")])
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))

        sink = io.BytesIO()
        real_stdout = sys.stdout
        wrapper = io.TextIOWrapper(sink, encoding="ascii", errors="strict")
        monkeypatch.setattr(sys, "stdout", wrapper)
        try:
            export(output_format=ExportFormat.csv, json_flag=False, target=None)
        finally:
            wrapper.flush()
            monkeypatch.setattr(sys, "stdout", real_stdout)
        return sink.getvalue()

    def test_a_line_break_inside_a_cell_survives_a_translating_stdout(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Windows' stdout translates "\\n" to "\\r\\n"; a cell must not be.

        The wrapper below translates the way a Windows console or redirect
        does.  Rows end in the platform's ending once, and the break inside the
        quoted section name comes back as the one byte the document holds.
        """
        from recoverage.cli import ExportFormat, export

        section = "sec\ntion"
        directory = _coverage_dir(tmp_path)
        _write_sections(directory, [section], [(section, 0, 100, "exact")])
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))
        sink = io.BytesIO()
        wrapper = io.TextIOWrapper(sink, encoding="utf-8", newline="\r\n")
        monkeypatch.setattr(sys, "stdout", wrapper)
        export(output_format=ExportFormat.csv, json_flag=False, target=None)
        wrapper.flush()
        raw = sink.getvalue()
        assert b'"sec\ntion"' in raw, raw
        header = raw.split(os.linesep.encode(), 1)[0]
        assert header.startswith(b"target,section,") and b"\r" not in header
        rows = list(csv.reader(io.StringIO(raw.decode("utf-8"), newline="")))
        assert rows[1][rows[0].index("section")] == section

    def test_non_ascii_section_survives_ascii_stdout(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        section = ".données_café"
        raw = self._export_to_ascii_stdout(tmp_path, monkeypatch, section)
        rows = list(csv.reader(io.StringIO(raw.decode("utf-8"))))
        # index() raises if the column is absent, so no >= 0 tautology needed.
        assert rows[1][rows[0].index("section")] == section

    def test_utf8_stream_is_a_passthrough_for_utf8_stdout(self) -> None:
        from recoverage.cli import _utf8_stream

        stdout = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
        assert _utf8_stream(stdout) is stdout

    def test_utf8_stream_reencodes_an_ascii_stdout(self) -> None:
        from recoverage.cli import _utf8_stream

        sink = io.BytesIO()
        stdout = io.TextIOWrapper(sink, encoding="ascii", errors="strict")
        pinned = _utf8_stream(stdout)
        assert pinned is not stdout
        pinned.write("café")
        pinned.flush()
        assert sink.getvalue() == "café".encode()

    def test_a_translating_stdout_emits_the_spelled_line_feeds(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A Windows stdout translates "\\n" to "\\r\\n"; the pin must stop it.

        The JSON and Markdown arms spell bare line feeds and ride
        ``typer.echo`` over the pinned stream, so an unpinned translating
        stdout turned every line into CRLF on redirect (and a name already
        holding one into CR-CR-LF).  ``_pin_utf8`` is the choke point the
        CSV arm shares, so pinning there covers every arm.
        """
        from recoverage.cli import ExportFormat, export

        section = "sec\ntion"
        directory = _coverage_dir(tmp_path)
        _write_sections(directory, [section], [(section, 0, 100, "exact")])
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))
        sink = io.BytesIO()
        wrapper = io.TextIOWrapper(sink, encoding="utf-8", newline="\r\n")
        monkeypatch.setattr(sys, "stdout", wrapper)
        export(output_format=ExportFormat.md, json_flag=False, target=None)
        wrapper.flush()
        raw = sink.getvalue()
        assert b"\r" not in raw, raw

    def test_a_failed_write_reports_and_does_not_close_stdout(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """A write that fails mid-export must say so, and must not close stdout.

        The redirect the operator is reading IS the file being written, so an
        ENOSPC halfway through leaves it truncated; the command reporting that
        with the row it stopped on is the whole difference between a usable
        and an unusable export. The wrapper ``_utf8_stream`` built owns
        stdout's buffer and its destructor closes what it wraps, so leaving it
        attached on the failure path turned one clear error into a closed
        stdout and a ValueError from the interpreter's final flush.
        """
        from recoverage.cli import ExportFormat, export

        directory = _coverage_dir(tmp_path)
        _write_sections(directory, [".text"], [(".text", 0, 100, "exact")])
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))

        buffer = self._FailingBuffer()
        real_stdout = sys.stdout
        wrapper = io.TextIOWrapper(buffer, encoding="ascii", errors="strict")
        monkeypatch.setattr(sys, "stdout", wrapper)
        try:
            with pytest.raises(typer.Exit) as raised:
                export(output_format=ExportFormat.csv, json_flag=False, target=None)
        finally:
            monkeypatch.setattr(sys, "stdout", real_stdout)
        assert raised.value.exit_code == 1
        # Exit 1 alone would also pass a silent `raise typer.Exit(1)` with no
        # report at all: the message must name the format, the progress and
        # the truncation, or a half-written file reads as a clean refusal.
        err = capsys.readouterr().err
        assert "CSV export failed" in err, err
        assert "truncated" in err, err
        # The wrapper must not have taken stdout's buffer down with it: the
        # error above was reported, and the interpreter still has to flush.
        assert not real_stdout.closed
        assert not real_stdout.buffer.closed

    @pytest.mark.parametrize("output_format", [ExportFormat.json, ExportFormat.md])
    def test_a_failed_write_reports_in_every_format(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        output_format: ExportFormat,
    ) -> None:
        """The other two formats must report a failed write the same way.

        Only the CSV arm had the guard, so `export --format md > out.md` on a
        full disk escaped the OSError as a traceback: the operator got a
        truncated file and a stack trace, with nothing naming the operation
        that failed. All three arms go through ``_export_write_failed`` now.
        """
        from recoverage.cli import export

        directory = _coverage_dir(tmp_path)
        _write_sections(directory, [".text"], [(".text", 0, 100, "exact")])
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))

        buffer = self._FailingBuffer()
        real_stdout = sys.stdout
        wrapper = io.TextIOWrapper(buffer, encoding="ascii", errors="strict")
        monkeypatch.setattr(sys, "stdout", wrapper)
        try:
            with pytest.raises(typer.Exit) as raised:
                export(output_format=output_format, json_flag=False, target=None)
        finally:
            monkeypatch.setattr(sys, "stdout", real_stdout)
        assert raised.value.exit_code == 1
        err = capsys.readouterr().err
        label = {ExportFormat.json: "JSON", ExportFormat.md: "Markdown"}[output_format]
        assert f"{label} export failed" in err, err
        assert "truncated" in err, err

    def test_a_failed_write_is_an_envelope_in_json_mode(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """The JSON arm's failure is the one stderr object, not prose.

        `--format json` is a JSON command, so its write failure was the one
        export error that broke the envelope contract: a consumer reading
        the last stderr line as the error object got the prose sentence.
        """
        from recoverage.cli import ExportFormat, export

        directory = _coverage_dir(tmp_path)
        _write_sections(directory, [".text"], [(".text", 0, 100, "exact")])
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))

        buffer = self._FailingBuffer()
        real_stdout = sys.stdout
        wrapper = io.TextIOWrapper(buffer, encoding="ascii", errors="strict")
        monkeypatch.setattr(sys, "stdout", wrapper)
        try:
            with pytest.raises(typer.Exit) as raised:
                export(output_format=ExportFormat.json, json_flag=False, target=None)
        finally:
            monkeypatch.setattr(sys, "stdout", real_stdout)
        assert raised.value.exit_code == 1
        err = capsys.readouterr().err
        lines = [line for line in err.splitlines() if line.strip()]
        body = json.loads(lines[-1])
        assert body["error"]["kind"] == "failure"
        assert "JSON export failed" in body["error"]["message"]

    @pytest.mark.parametrize("output_format", [ExportFormat.json, ExportFormat.md])
    def test_a_broken_pipe_still_reaches_main(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        output_format: ExportFormat,
    ) -> None:
        """A pipe that closes early must propagate, not become a write error.

        ``export | head`` is a documented use and ``main()`` owns it (devnull,
        then exit 1). Swallowing the BrokenPipeError as a failed write would
        report a full disk that does not exist.
        """
        from recoverage.cli import export

        directory = _coverage_dir(tmp_path)
        _write_sections(directory, [".text"], [(".text", 0, 100, "exact")])
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))

        real_stdout = sys.stdout
        wrapper = io.TextIOWrapper(self._ClosedPipe(), encoding="utf-8", errors="strict")
        monkeypatch.setattr(sys, "stdout", wrapper)
        try:
            with pytest.raises(BrokenPipeError):
                export(output_format=output_format, json_flag=False, target=None)
        finally:
            monkeypatch.setattr(sys, "stdout", real_stdout)


@pytest.mark.skipif(not HAS_DB, reason="no coverage documents")
class TestCheckFailureExit:
    def test_below_threshold_exits_1(self) -> None:
        """A tracked section under the threshold must exit 1 (the CI gate's
        real failure mode — previously only the tautological (0,1) assertion
        existed)."""
        # The synthetic DB's .text is ~87.5% covered (112/128 bytes) — a
        # threshold above that fails the gate with the real coverage path.
        result = runner.invoke(app, ["check", "--min-coverage", "90", "--json"])
        assert result.exit_code == 1
        payload = json.loads(result.output)
        assert payload["passed"] is False
        # `any(...)` over an empty list is False, so a FAIL verdict must be
        # present, not merely not-absent: pin the synthetic `.text` FAIL.
        by_section = {r["section"]: r for r in payload["results"]}
        assert by_section[".text"]["status"] == "FAIL", payload


@pytest.mark.skipif(not HAS_DB, reason="no coverage documents")
class TestStatsJson:
    def test_stats_json_output(self) -> None:
        """stats --json must emit a parseable list of per-target stat dicts."""
        result = runner.invoke(app, ["stats", "--json"])
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert isinstance(data["items"], list)
        assert data["items"]
        assert data["total"] == len(data["items"])
        assert "target" in data["items"][0]
        assert "sections" in data["items"][0]
        assert ".text" in data["items"][0]["sections"]

    def test_live_sqlite_metadata_reports_what_toml_reports(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A live project with SQLite function metadata reports what its TOML twin does.

        Both hold the recorded comparison's one STUB row. The SQLite project has
        no ``rebrew-functions.toml``, so the row reaches the report only through
        the backend its config selects.
        """
        from test_ops_retained import recorded_sample

        monkeypatch.delenv("RECOVERAGE_SNAPSHOTS", raising=False)
        reports: dict[str, Any] = {}
        for backend in ("toml", "sqlite"):
            root = tmp_path / backend
            recorded_sample(root, backend)
            monkeypatch.chdir(root)
            result = runner.invoke(app, ["stats", "--json"])
            assert result.exit_code == 0, result.output
            reports[backend] = json.loads(result.stdout)
        assert reports["sqlite"] == reports["toml"]
        [item] = reports["sqlite"]["items"]
        assert item["target"] == "sample"
        assert item["summary"]["totalFunctions"] == 1
        assert item["summary"]["stubCount"] == 1


_REPLICATED = Path(__file__).parent / "fixtures" / "replication"
_REPLICATION_DOCUMENTS = (".rebrew/metadata-journal.toml", ".rebrew/metadata-replication.toml")
#: One project per rebrew release that wrote it (tests/fixtures/replication/NOTE.txt).
_WRITERS = sorted(
    (path.name for path in _REPLICATED.iterdir() if path.is_dir()),
    key=lambda name: tuple(int(part) for part in name.removeprefix("rebrew-").split(".")),
)


def _replication_layout(root: Path) -> list[tuple[int, list[list[str]]]]:
    """Each replication document's ``format`` and the field names of its records."""
    import tomllib

    layout = []
    for name in _REPLICATION_DOCUMENTS:
        doc = tomllib.loads((root / name).read_text(encoding="utf-8"))
        layout.append((doc["format"], [sorted(row) for row in doc["records"].values()]))
    return layout


class TestReplicatedMetadata:
    """A replicated project (SQLite and TOML backends) is read through the rebrew recoverage pins.

    Another rebrew writes the project's journal and replication state; rebrew
    6.45.1 refused every record rebrew 6.59.0 wrote, so live mode listed every
    target as unreadable.  The pinned rebrew reads every layout a release
    wrote: format 1 without and with ``content_sha256`` and format 2.
    """

    def test_the_fixtures_cover_both_formats(self) -> None:
        formats = {_replication_layout(_REPLICATED / writer)[0][0] for writer in _WRITERS}
        assert formats == {1, 2}

    @pytest.mark.parametrize("writer", _WRITERS)
    def test_live_mode_reads_a_project_a_rebrew_release_replicated(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, writer: str
    ) -> None:
        from test_ops_retained import recorded_sample

        monkeypatch.delenv("RECOVERAGE_SNAPSHOTS", raising=False)
        reports: dict[str, Any] = {}
        for kind in ("toml", "replicated"):
            root = tmp_path / kind
            recorded_sample(root, "toml")
            if kind == "replicated":
                for name in (
                    "rebrew-project.toml",
                    "rebrew-functions.toml",
                    *_REPLICATION_DOCUMENTS,
                ):
                    (root / name).parent.mkdir(exist_ok=True)
                    (root / name).write_bytes((_REPLICATED / writer / name).read_bytes())
            monkeypatch.chdir(root)
            result = runner.invoke(app, ["stats", "--json"])
            assert result.exit_code == 0, result.output
            reports[kind] = json.loads(result.stdout)
        assert reports["replicated"] == reports["toml"]
        [item] = reports["replicated"]["items"]
        assert item["summary"]["stubCount"] == 1

    def test_the_pinned_rebrew_writes_the_newest_fixture_layout(self, tmp_path: Path) -> None:
        """A rebrew pin that moves the replication format or its record fields fails here.

        Add a fixture written by the new pin (``tests/fixtures/replication/NOTE.txt``)
        and roll the rebrew engine with this recoverage: a rebrew that reads an
        older format refuses the store this recoverage writes.
        """
        from rebrew.config import load_config
        from rebrew.metadata_transfer import reconcile_metadata
        from test_ops_retained import recorded_sample

        newest = _REPLICATED / _WRITERS[-1]
        recorded_sample(tmp_path, "toml")
        for name in ("rebrew-project.toml", "rebrew-functions.toml"):
            (tmp_path / name).write_bytes((newest / name).read_bytes())
        reconcile_metadata(load_config(tmp_path, target="sample"))
        assert _replication_layout(tmp_path) == _replication_layout(newest)


class TestStatsNullSectionSize:
    def test_stats_survives_null_section_size(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A coverage document with no recorded size for a section that has
        cells must render as "0 B", not crash `recoverage stats`/`export` with
        a raw TypeError from f"{size_bytes:,}" (None is not formattable).

        TOML has no null: the schema's NULL ``sections.size`` — the .bss shape,
        which has no file extent — is the absent key, and the reader defaults
        it to 0.
        """
        directory = _coverage_dir(tmp_path)
        # .bss shape: a cell to report and no va/size/fileOffset at all.
        write_coverage(directory, FIXTURE_TARGET, {".bss": {"cells": [cell(0, 16, "none")]}})

        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))
        result = runner.invoke(app, ["stats"])
        assert result.exit_code == 0
        assert ".bss" in result.output
        assert "0 B" in result.output


class TestUnreadableCoverageCleanExit:
    """A document that cannot be read as coverage must exit 2 with a rebuild
    hint, not a traceback (same contract as _select_targets).

    The SQLite era probed a partially-created database — one that listed
    targets but had none of the tables the stats queries needed.  The document
    era's equivalent is a file that carries the ``coverage-*.toml`` name and
    none of the schema, which the reader skips; with no readable document left
    the command has nothing to report coverage from.
    """

    def test_stats_clean_error_on_unreadable_document(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        directory = _coverage_dir(tmp_path)
        # Valid TOML, wrong shape: `sections` is a table of tables in the
        # schema, so a string here is what makes the reader refuse the file.
        (directory / f"coverage-{FIXTURE_TARGET}.toml").write_text(
            'version = 1\ntarget = "T"\nsections = "not a table"\n', encoding="utf-8"
        )

        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))
        result = runner.invoke(app, ["stats"])
        assert result.exit_code == 2
        assert "Fix the reported inputs" in result.output
        # The unreadable document must surface as the clean exit 2 above, not
        # as a leaked reader error riding out through the runner.
        assert "Traceback" not in result.output
        assert not isinstance(result.exception, CoverageTomlError)


class TestBrokenProjectFile:
    """A present but invalid rebrew-project.toml must not select another database."""

    def test_stats_exits_2(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("RECOVERAGE_SNAPSHOTS", raising=False)
        monkeypatch.chdir(tmp_path)
        (tmp_path / "rebrew-project.toml").write_text("this is not valid toml }{", encoding="utf-8")
        result = runner.invoke(app, ["stats"])
        text = result.output + (result.stderr or "")
        assert result.exit_code == 2, text
        assert "not valid TOML" in text
        assert "Traceback" not in text

    def test_stats_json_reports_the_parse_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("RECOVERAGE_SNAPSHOTS", raising=False)
        monkeypatch.chdir(tmp_path)
        (tmp_path / "rebrew-project.toml").write_text("this is not valid toml }{", encoding="utf-8")
        result = runner.invoke(app, ["stats", "--json"])
        assert result.exit_code == 2, result.output
        error = _error_body(result)
        assert error["kind"] == "usage"
        assert "not valid TOML" in error["message"]
        assert result.stdout == ""


# ── check: exit-code and verdict contracts ────────────────────────


class TestCheckMissingDbExitCode:
    def test_missing_db_exits_2(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """A missing coverage set is an infrastructure error: docs/REFERENCE.md documents
        exit 2 for `check` (coverage missing/unreadable), distinct from the
        gate-failure exit 1 a CI consumer acts on."""
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(tmp_path / "db"))
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(app, ["check", "--min-coverage", "60"])
        assert result.exit_code == 2
        assert "coverage not found" in result.output
        # The plain line names the two ways out: build, or point elsewhere.
        assert "rebrew coverage export --output" in result.output
        assert "RECOVERAGE_SNAPSHOTS" in result.output


class TestUnreadableCoverageNamesTheDocument:
    """Documents that exist and do not parse are not "no document".

    The line used to read "cannot read coverage at DIR: DIR: no
    coverage-*.toml document; run 'rebrew coverage build' (run 'rebrew
    coverage build' to rebuild it)": the directory twice, the advice twice,
    and a claim that no document existed beside the one that did.
    """

    def _broken_dir(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
        directory = tmp_path / "db"
        directory.mkdir()
        (directory / "coverage-GAME.toml").write_text("version = [\n", encoding="utf-8")
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))
        return directory

    def test_the_error_names_each_file_and_its_parse_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self._broken_dir(tmp_path, monkeypatch)
        result = runner.invoke(app, ["check", "--min-coverage", "60"])
        assert result.exit_code == 2
        assert "could be read:\n  coverage-GAME.toml: malformed TOML (" in result.stderr
        assert "no readable coverage targets" not in result.stderr
        assert result.stderr.count("Fix the reported inputs") == 1

    def test_the_json_error_is_unchanged(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The machine channel keeps its message: a script may match on it."""
        self._broken_dir(tmp_path, monkeypatch)
        result = runner.invoke(app, ["check", "--min-coverage", "60", "--json"])
        assert result.exit_code == 2
        error = _error_body(result)
        assert error["message"].startswith("cannot read coverage: ")
        assert "no readable coverage targets" in error["message"]
        assert result.stdout == ""


def test_backup_to_a_path_ending_in_a_separator_writes_into_that_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`--to backups/` is a directory even when it does not exist yet.

    The separator was dropped with the path, so the archive was written as a
    FILE named "backups" with no extension, and the next run replaced it.
    """
    directory = tmp_path / "db"
    directory.mkdir()
    write_coverage(directory, "GAME", {".text": {"va": 0x1000, "size": 1, "cells": []}})
    monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))
    target = tmp_path / "backups"
    result = runner.invoke(app, ["backup", "--to", f"{target}/"])
    assert result.exit_code == 0, result.output
    assert target.is_dir()
    [archive] = target.iterdir()
    assert archive.name.startswith("coverage-")
    assert archive.suffix == ".tar"


@pytest.mark.parametrize(
    "raw", ["", "   ", "  backups", "backups  ", "\ufeff", "\ufeffbackups", "backups\u200b"]
)
def test_backup_to_a_blank_or_padded_path_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, raw: str
) -> None:
    """A present-but-blank ``--to`` names no directory.

    ``--to ""`` fell through to ``RECOVERAGE_BACKUP_DIR``/the default
    beside the coverage set (the archive landed where nobody named),
    and ``--to "   "`` wrote a file of spaces in the cwd.  Same refusal
    the environment spelling gets; an absent ``--to`` is the only
    spelling that falls back.
    """
    directory = tmp_path / "db"
    directory.mkdir()
    write_coverage(directory, "GAME", {".text": {"va": 0x1000, "size": 1, "cells": []}})
    monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))
    monkeypatch.setenv("RECOVERAGE_BACKUP_DIR", str(tmp_path / "elsewhere"))
    result = runner.invoke(app, ["backup", "--to", raw, "--json"])
    assert result.exit_code == 2, result.output
    assert "Traceback" not in result.output
    assert not (tmp_path / "elsewhere").exists()
    assert _error_body(result)["kind"] == "usage"


class TestJsonErrorEnvelope:
    """A machine-readable mode answers every failure in one shape.

    `check --json` emitted a JSON envelope for a failed gate, a bad
    --min-coverage and an empty result set, but a missing coverage set and an
    unknown --target still printed a plain stderr line, and `stats --json` /
    `export --format json` had no envelope at all.  A script piping the JSON
    channel into a parser therefore had to special-case which failure it was.
    Every failure in a --json mode now answers
    {"error": {"kind", "message", "hint"}} as the last stderr line, with the
    exit status unchanged. Stdout stays empty so a parser never reads the
    envelope as data.
    """

    MISSING = "coverage not found"

    def test_check_json_missing_db(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(tmp_path / "db"))
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(app, ["check", "--min-coverage", "60", "--json"])
        assert result.exit_code == 2
        error = _error_body(result)
        assert self.MISSING in error["message"]
        assert error["kind"] == "usage"
        assert result.stdout == ""

    def test_stats_json_missing_db(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(tmp_path / "db"))
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(app, ["stats", "--json"])
        assert result.exit_code == 1
        error = _error_body(result)
        assert self.MISSING in error["message"]
        assert error["kind"] == "failure"
        assert result.stdout == ""

    def test_export_json_missing_db(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(tmp_path / "db"))
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(app, ["export", "--format", "json"])
        assert result.exit_code == 1
        error = _error_body(result)
        assert self.MISSING in error["message"]
        assert error["kind"] == "failure"
        assert result.stdout == ""

    def test_unreadable_document_is_unreadable_not_usage(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A document that does not parse exits 2 like a bad flag, but its
        kind is ``unreadable``, not ``usage``: the exit code is shared, the
        kind is how a script tells a broken document from its own typo."""
        directory = tmp_path / "db"
        directory.mkdir()
        (directory / "coverage-GAME.toml").write_text("broken = [", encoding="utf-8")
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))
        monkeypatch.chdir(tmp_path)
        for argv in (
            ["stats", "--json"],
            ["check", "--min-coverage", "60", "--json"],
            ["export", "--format", "json"],
        ):
            result = runner.invoke(app, argv)
            assert result.exit_code == 2, argv
            error = _error_body(result)
            assert error["kind"] == "unreadable", argv
            assert error["message"].startswith("cannot read coverage: ")
            assert result.stdout == ""

    def test_csv_export_keeps_the_human_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A non-JSON format has no machine channel to fill, so its failure
        stays a stderr line and stdout carries nothing a parser could
        misread as data."""
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(tmp_path / "db"))
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(app, ["export", "--format", "csv"])
        assert result.exit_code == 1
        assert result.stdout == ""
        assert self.MISSING in result.stderr

    @pytest.mark.skipif(not HAS_DB, reason="no coverage documents")
    def test_unknown_target_is_an_envelope(self) -> None:
        for argv in (
            ["stats", "--json", "--target", "no-such-target"],
            ["check", "--min-coverage", "0", "--json", "--target", "no-such-target"],
        ):
            result = runner.invoke(app, argv)
            assert result.exit_code == 1, argv
            error = _error_body(result)
            assert error["message"] == "target not found: 'no-such-target'"
            assert error["kind"] == "failure"
            assert result.stdout == ""

    def test_a_parse_error_is_an_envelope_in_json_mode(self) -> None:
        """A bad flag never reaches a command, so only the click hook can
        envelope it; the vendored classes it patches are typer's, not
        click's (see TestTyperPrivateClickBinding in test_supply_chain)."""
        result = runner.invoke(app, ["--json", "stats", "--bogus-flag"])
        assert result.exit_code == 2
        error = _error_body(result)
        assert error["kind"] == "usage"
        assert "--bogus-flag" in error["message"]
        assert result.stdout == ""

    def test_a_parse_error_stays_human_in_text_mode(self) -> None:
        result = runner.invoke(app, ["stats", "--bogus-flag"])
        assert result.exit_code == 2
        # Typer forces a terminal under GITHUB_ACTIONS or FORCE_COLOR; read the plain text.
        assert "No such option: --bogus-flag" in Text.from_ansi(result.output).plain
        assert '"error"' not in result.output

    def test_a_flag_token_after_a_value_option_is_its_missing_argument(
        self, monkeypatch: Any
    ) -> None:
        """``stats --target --json`` bound the target ``--json`` (click hands
        the next token to a value option whatever it spells), so the run
        answered its project error for a flag the caller meant as a flag.
        The group callback names the missing argument instead, in the
        parser's own usage shape."""
        monkeypatch.setattr(sys, "argv", ["recoverage", "stats", "--target", "--no-color"])
        result = runner.invoke(app, ["stats", "--target", "--no-color"])
        assert result.exit_code == 2
        stderr = Text.from_ansi(result.stderr).plain
        assert "Option '--target' requires an argument." in stderr
        assert "Usage: recoverage stats" in stderr

    def test_a_swallowed_flag_is_an_envelope_in_json_mode(self, monkeypatch: Any) -> None:
        """The same swallow beside a global ``-o json`` is the ``usage``
        envelope, not prose with a JSON request."""
        monkeypatch.setattr(
            sys, "argv", ["recoverage", "-o", "json", "stats", "--target", "--json"]
        )
        result = runner.invoke(app, ["-o", "json", "stats", "--target", "--json"])
        assert result.exit_code == 2
        error = _error_body(result)
        assert error["kind"] == "usage"
        assert error["message"] == "Option '--target' requires an argument."
        assert result.stdout == ""

    def test_a_negative_value_after_a_value_option_still_reaches_its_validator(
        self,
    ) -> None:
        """``--min-coverage -5`` is a value, not a flag: the scan must not
        eat it, and the range validator (not the missing-argument arm)
        answers."""
        result = runner.invoke(app, ["check", "--min-coverage", "-5"])
        assert result.exit_code == 2
        assert "requires an argument" not in result.stderr

    def test_a_missing_option_argument_keeps_its_usage_line(self, monkeypatch: Any) -> None:
        """`stats --target` with no value raised BadOptionUsage with no ctx.

        Typer's parser never attaches one, so the rich panel printed with
        no Usage line and no Try-hint, unlike every sibling usage error.
        The hook attaches the context the argv names before delegating.
        CliRunner never replaces sys.argv, so name it as a console run
        would (same mirror as the repeated-output scanner test).
        """
        monkeypatch.setattr(sys, "argv", ["recoverage", "stats", "--target"])
        result = runner.invoke(app, ["stats", "--target"])
        assert result.exit_code == 2
        stderr = Text.from_ansi(result.stderr).plain
        assert "requires an argument" in stderr
        assert "Usage: recoverage stats" in stderr
        assert "Try 'recoverage stats --help' for help." in stderr


class TestHelpMarkup:
    """`--help` is rendered through Rich, so a reStructuredText spelling in a
    command docstring reaches the user verbatim: double backticks around a
    flag name print as ``` ``--no-open`` ``` rather than as emphasis."""

    @pytest.mark.parametrize("command", ["serve", "open"])
    def test_no_raw_rest_markup_in_help(self, command: str) -> None:
        result = runner.invoke(app, [command, "--help"])
        assert result.exit_code == 0
        assert "``" not in result.output


@pytest.mark.skipif(not HAS_DB, reason="no coverage documents")
class TestStatsOutputStart:
    def test_first_target_heading_starts_the_output(self) -> None:
        """The first heading carried a leading newline no later heading did,
        so redirected output opened with an empty line.  `export --format md`
        already refuses that leading blank; the table must agree."""
        result = runner.invoke(app, ["stats"])
        assert result.exit_code == 0
        assert result.stdout.startswith("FAKEDLL")


class TestCheckExplicitUntrackedSectionVerdict:
    def test_fail_verdict_reaches_json_output(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Gating an explicitly requested untracked section records FAIL; that
        verdict — not the generic 'nothing was checked' error object — must be
        what --json emits."""
        directory = _coverage_dir(tmp_path)
        _write_sections(
            directory,
            [".text", ".rdata"],
            [(".text", 0, 100, "exact"), (".rdata", 0, 100, "none")],
        )
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))

        result = runner.invoke(
            app, ["check", "--min-coverage", "60", "--section", ".rdata", "--json"]
        )
        assert result.exit_code == 1
        payload = json.loads(result.output)
        assert payload["passed"] is False
        assert payload["results"] == [
            {
                "target": FIXTURE_TARGET,
                "section": ".rdata",
                "status": "FAIL",
                "reason": "no tracked cells; coverage is not recorded for this section",
            }
        ]
        assert "nothing was checked" not in result.output

    def test_all_untracked_still_errors_without_verdicts(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """With no explicit section and nothing tracked anywhere, the guard
        still fires: no recorded coverage must not pass vacuously."""
        directory = _coverage_dir(tmp_path)
        # .text carries no cell at all (the SQLite version dropped the one it
        # had), so only .rdata's untracked 'none' cell is left to evaluate.
        _write_sections(directory, [".text", ".rdata"], [(".rdata", 0, 100, "none")])
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))

        result = runner.invoke(app, ["check", "--min-coverage", "0", "--json"])
        assert result.exit_code == 1
        error = _error_body(result)
        assert error["message"] == "no tracked sections; nothing was checked"
        assert error["kind"] == "failure"


class TestEphemeralPort:
    """``--port 0`` asks the OS for a free port, so nothing may print the 0.

    The banner, the config block, ``/api/health`` and the URL the browser is
    handed are read by a person or a script rather than fed back into
    ``bind()``: naming port 0 there produces a tab that cannot connect and a
    health report whose port is not one the listener answers on.
    """

    def test_a_named_port_is_left_alone(self) -> None:
        assert devserver.resolve_listen_port(8123, "127.0.0.1") == 8123

    def test_hex_addr_width_must_be_a_width(self) -> None:
        # server.hex_addr is the one address spelling; a bool width formatted
        # as 0Truex and a float width broke the mask shift, both raising out
        # of a render. Non-int widths spell at the default instead.
        assert server.hex_addr(-1, True) == "0xffffffff"  # type: ignore[arg-type]
        assert server.hex_addr(255, 8.0) == "0x000000ff"  # type: ignore[arg-type]
        assert server.hex_addr(-1, 8) == "0xffffffff"

    def test_an_out_of_range_port_is_refused_not_echoed(self) -> None:
        # 65536+ is not a port: echoing it made the banner name a number no
        # socket can bind (bind raises OverflowError, not the OSError the
        # serve handler explains), so the refusal belongs here, beside the
        # type check, with the range config.py already enforces.
        for bad in (-1, 65536, 70000, 2**40):
            with pytest.raises(ValueError, match="not in the range"):
                devserver.resolve_listen_port(bad, "127.0.0.1")

    def test_zero_resolves_to_a_port_this_host_can_bind(self) -> None:
        port = devserver.resolve_listen_port(0, "127.0.0.1")
        assert port > 0
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", port))

    def test_the_probe_binds_the_family_the_listener_will_hold(self) -> None:
        """The probe and the listener must not resolve the family separately.

        The probe used to take ``infos[0][0]`` (whichever answer the resolver
        listed first) while ``_server_class_for`` took IPv6 only when EVERY
        answer was IPv6.  On a dual-stack host that reserved the port on the
        IPv6 socket and printed a number the AF_INET listener then failed to
        bind, so ``--port 0`` published a port the server never held.  One
        definition, read by both, is the fix; this pins that they read it.
        """
        for host in ("127.0.0.1", "::1", "localhost"):
            family = devserver.listen_family(host)
            assert _server_class_for(host).address_family is family, host

    def test_a_bind_the_probe_cannot_make_keeps_the_zero(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A host that resolves but is not bindable reports 0, not a number.

        The listener fails on that address with the resolver's and the OS's
        own error and a better message; a port taken off a socket this process
        could not open would be a number nothing ever answers on.  The 0 is a
        fallback, not a resolution, so the fallback says it decides nothing:
        :func:`devserver.listen_family` logs its undecided arms the same way,
        and a silent 0 reads in the banner as a resolved free port.
        """
        with caplog.at_level(logging.DEBUG, logger="recoverage"):
            assert devserver.resolve_listen_port(0, "192.0.2.1") == 0
        assert any("deciding nothing" in r.getMessage() for r in caplog.records)

    def test_banner_and_config_name_the_bound_port(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        class _StubApp:
            @staticmethod
            def run(**kwargs: Any) -> None:
                _listen_once(**kwargs)
                raise KeyboardInterrupt

        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr("recoverage.webapp.app", _StubApp)
        monkeypatch.setattr(cli, "open_browser", lambda _url: None)
        monkeypatch.setattr(sys, "argv", ["recoverage", "serve", "--port", "0", "--no-open"])
        with pytest.raises(SystemExit) as exc:
            cli.main()
        assert exc.value.code == 0
        out = capsys.readouterr().out
        assert ":0" not in out
        bound = int(out.split("Serving coverage dashboard at http://127.0.0.1:")[1].split()[0])
        assert bound > 0
        # The config block is the other reader of the value (/api/health
        # serves it), and it has to be the same number.
        assert f"port={bound}" in out


class TestServeInstallsTheResolvedOriginList:
    """`serve` installs and reports the RESOLVED allowlist, never `--cors-origin`.

    The flag is `list[str] | None` and is None for every invocation that
    does not spell it out, so passing it on reaches `list(None)` inside
    `configure_security` and `",".join(None)` inside `active_config`: a bare
    `recoverage serve` died on a TypeError before the listener bound.  The
    values both callers want are `resolved.cors_origins`, which
    `_resolve_serve_config` normalized and dropped to empty when CORS is off.
    """

    @staticmethod
    def _serve(argv: list[str], monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> str:
        class _StubApp:
            @staticmethod
            def run(**kwargs: Any) -> None:
                _listen_once(**kwargs)
                raise KeyboardInterrupt

        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr("recoverage.webapp.app", _StubApp)
        monkeypatch.setattr(cli, "open_browser", lambda _url: None)
        monkeypatch.setattr(sys, "argv", ["recoverage", *argv])
        with pytest.raises(SystemExit) as exc:
            cli.main()
        assert exc.value.code == 0
        return str(server.ACTIVE_CONFIG["cors_origin"])

    def test_no_flag_installs_and_reports_no_origin(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        assert self._serve(["serve", "--no-open"], monkeypatch, tmp_path) == "none"

    def test_the_installed_allowlist_is_the_normalized_one(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        reported = self._serve(
            ["serve", "--cors", "--cors-origin", "http://localhost:5173", "--no-open"],
            monkeypatch,
            tmp_path,
        )
        assert reported == "http://localhost:5173"
        assert server.cors_allowed_origins() == ("http://localhost:5173",)


class TestServePortRange:
    def test_out_of_range_port_rejected_cleanly(self) -> None:
        """--port 99999 must be a clean CLI validation error, not an
        OverflowError traceback from socket.bind after startup."""
        result = runner.invoke(app, ["serve", "--port", "99999", "--no-open"])
        assert result.exit_code == 2, result.output
        assert "OverflowError" not in result.output
        assert "not in the range" in result.output

    def test_open_port_range_validated(self) -> None:
        """`open` resolves the port through the same range check `serve`
        does, so an out-of-range value is a clean validation error naming the
        range. Exit code alone is satisfied by a typo'd flag or a missing DB."""
        result = runner.invoke(app, ["open", "--port", "70000"])
        assert result.exit_code == 2, result.output
        assert "Traceback" not in result.output
        assert "not in the range" in result.output


def _listening_open(monkeypatch: pytest.MonkeyPatch) -> None:
    """Answer `open` probe at once so it takes its immediate-launch arm."""
    monkeypatch.setattr("recoverage.cli._is_listening", lambda _url: True)


class TestOpenPort:
    """`open` targets the port `serve` would use, so the env reaches it too."""

    def test_env_port_is_the_default(self, monkeypatch: Any) -> None:
        opened: list[str] = []
        monkeypatch.setenv("RECOVERAGE_PORT", "9100")
        _listening_open(monkeypatch)
        monkeypatch.setattr("recoverage.cli.open_browser", lambda url: opened.append(url) or True)
        result = runner.invoke(app, ["open"])
        assert result.exit_code == 0
        assert opened == ["http://127.0.0.1:9100"]

    def test_flag_beats_env(self, monkeypatch: Any) -> None:
        opened: list[str] = []
        monkeypatch.setenv("RECOVERAGE_PORT", "9100")
        _listening_open(monkeypatch)
        monkeypatch.setattr("recoverage.cli.open_browser", lambda url: opened.append(url) or True)
        result = runner.invoke(app, ["open", "--port", "9200"])
        assert result.exit_code == 0
        assert opened == ["http://127.0.0.1:9200"]

    def test_invalid_env_port_exits_2(self, monkeypatch: Any) -> None:
        monkeypatch.setenv("RECOVERAGE_PORT", "not-a-port")
        result = runner.invoke(app, ["open"])
        assert result.exit_code == 2
        assert "RECOVERAGE_PORT" in result.output

    def test_port_zero_is_refused(self, monkeypatch: Any) -> None:
        """`--port 0` is a request for an ephemeral port, not an address.

        `open` has no way to learn which one the server bound, so opening
        http://127.0.0.1:0 would pop a tab that cannot connect and report
        success. The refusal is a usage error and says where the real port is.
        """
        opened: list[str] = []
        monkeypatch.setattr("recoverage.cli.open_browser", lambda url: opened.append(url) or True)
        result = runner.invoke(app, ["open", "--port", "0"])
        assert result.exit_code == 2
        assert opened == []
        assert "banner" in result.stderr

    def test_env_port_zero_is_refused(self, monkeypatch: Any) -> None:
        monkeypatch.setenv("RECOVERAGE_PORT", "0")
        result = runner.invoke(app, ["open"])
        assert result.exit_code == 2, result.output
        assert "RECOVERAGE_PORT" in result.output, result.output
        assert "free port" in result.output, result.output

    @pytest.mark.parametrize(
        "argv",
        [
            ["-o", "json", "open", "--port", "0"],
            ["open", "--json", "--port", "abc"],
            ["-o", "json", "open", "--bind", "10.0.0.5:80"],
        ],
    )
    def test_open_usage_errors_are_a_json_envelope_in_json_mode(self, argv: list[str]) -> None:
        """Every `open` refusal goes through the same envelope as the rest.

        `open` exited through bare _secho, so `-o json` produced prose on
        stderr beside a JSON-shaped stdout contract: a script parsing the
        last stderr line as the error object read a sentence, not an object.
        """
        result = runner.invoke(app, argv)
        assert result.exit_code == 2
        assert result.stdout == ""
        assert _error_body(result)["kind"] == "usage"

    def test_no_browser_exits_1(self, monkeypatch: Any) -> None:
        """Nothing was launched, so exit 0 would be a false success.

        The headless case is the one a script hits: a container entrypoint
        runs `recoverage open`, no opener exists, and the exit code is the only
        thing it gets.
        """
        monkeypatch.setattr("recoverage.cli.open_browser", lambda url: False)
        _listening_open(monkeypatch)
        result = runner.invoke(app, ["open"])
        assert result.exit_code == 1
        assert "no browser available" in result.stderr

    def test_no_browser_failure_is_a_json_envelope_in_json_mode(self, monkeypatch: Any) -> None:
        monkeypatch.setattr("recoverage.cli.open_browser", lambda url: False)
        _listening_open(monkeypatch)
        result = runner.invoke(app, ["open", "--json"])
        assert result.exit_code == 1
        assert result.stdout == ""
        assert _error_body(result)["kind"] == "failure"

    def test_attached_output_spelling_reads_as_json_intent(self, monkeypatch: Any) -> None:
        """`-o=json` names JSON intent for the error envelope, not `json` to click.

        Click reads the value as `=json` and rejects it either way; the
        argv scanner that decides text vs envelope must read the intent
        the operator spelled, or the same rejection came back as prose.
        CliRunner replaces sys.argv, so the scanner is driven directly.
        """
        from recoverage.cli import _argv_requests_json

        monkeypatch.setattr(sys, "argv", ["recoverage", "-o=json", "stats"])
        assert _argv_requests_json() is True
        monkeypatch.setattr(sys, "argv", ["recoverage", "-o=bogus", "stats"])
        assert _argv_requests_json() is False

    @pytest.mark.parametrize(
        ("argv", "envelope"),
        [
            # Click validates only the last -o; the scanner must agree, or
            # `-o json -o bogus` answered JSON over a value click rejected
            # and `-o bogus -o json` prose over JSON intent.
            (["-o", "bogus", "-o", "json", "stats", "--bogus"], True),
            (["-o", "json", "-o", "bogus", "stats", "--bogus"], False),
            (["-o", "text", "-o", "json", "stats", "--bogus"], True),
            (["-o", "json", "-o", "text", "stats", "--bogus"], False),
            # An explicit -o choice outranks a bare --json either side of
            # it, mirroring _json_on; a rejected -o beside --json still
            # refuses with the envelope --json named.
            (["-o", "text", "--json", "--bogus"], False),
            (["--json", "-o", "text", "--bogus"], False),
            (["-o", "bogus", "--json", "stats"], True),
            (["--json", "-o", "bogus", "stats"], True),
        ],
    )
    def test_repeated_output_scanner_agrees_with_click(
        self, argv: list[str], envelope: bool, monkeypatch: Any
    ) -> None:
        """The pre-callback scanner reads intent the way click parses -o.

        The root callback never runs for a usage error, so the scanner is
        the only source of intent; reading the first -o (or letting a bare
        --json override a later -o text) put the envelope on the wrong
        side of stderr for a rejection click had already decided.
        CliRunner passes args explicitly and never replaces sys.argv, so
        name the argv the parse is reading, as a console run would.
        """
        monkeypatch.setattr(sys, "argv", ["recoverage", *argv])
        result = runner.invoke(app, argv)
        assert result.exit_code == 2, result.output
        if envelope:
            assert _error_body(result)["kind"] == "usage", result.stderr
        else:
            with pytest.raises((json.JSONDecodeError, KeyError)):
                _error_body(result)

    def test_bad_ops_log_level_is_an_envelope_in_json_mode(self, monkeypatch: Any) -> None:
        """`ops serve` refuses a bad log level in the caller's format."""
        monkeypatch.setenv("RECOVERAGE_LOG_LEVEL", "bogus-xyz")
        result = runner.invoke(app, ["-o", "json", "ops", "serve"])
        assert result.exit_code == 2
        assert result.stdout == ""
        assert _error_body(result)["kind"] == "usage"

    def test_nothing_reaches_stdout(self, monkeypatch: Any) -> None:
        """`open` writes status, not data, so a failed launch cannot read as
        a success to a caller that captured stdout.

        "Opening <url>" used to go to stdout on every run, including the
        headless one that exits 1, so a script treating a non-empty stdout as
        an opened dashboard was wrong exactly where the exit code already said
        so.  ``regen`` sends its progress line to stderr for this reason and
        ``export`` reserves stdout for the rows.
        """
        for launched in (True, False):
            with cli._OPENED_URLS_LOCK:
                cli._OPENED_URLS.clear()
            # The on-disk claim is the cross-process half of the same
            # ledger: clearing only the dict would leave the first
            # iteration's claim silencing the second's launch.
            claim = cli._opened_url_claim_path("http://127.0.0.1:8001")
            if claim is not None:
                claim.unlink(missing_ok=True)
            _listening_open(monkeypatch)
            monkeypatch.setattr("recoverage.cli.open_browser", lambda url, ok=launched: ok)
            result = runner.invoke(app, ["open"])
            assert result.exit_code == (0 if launched else 1)
            assert result.stdout == ""
            assert "Opening http://127.0.0.1:8001" in result.stderr


class TestDashboardUrl:
    """One rule for the URL a browser opens, shared by `serve` and `open`.

    `serve` opens its own tab through ``cli.dashboard_url``, and ``recoverage
    open`` is the same question asked in a second terminal. When they answered
    it separately — ``open`` hard-coding 127.0.0.1 and ``serve`` keeping
    loopback for every remote bind — a deployment that moved the server onto a
    NAMED interface (a container publishing 8001, ``--bind 10.0.0.5``) got a tab
    pointed at a socket the bind never reached: a connection refused from the
    server the reader was trying to open.
    """

    @pytest.mark.parametrize(
        ("bind", "expected"),
        [
            ("127.0.0.1", "http://127.0.0.1:8001"),
            ("localhost", "http://localhost:8001"),
            # A wildcard names every interface and neither answer is a
            # destination a browser can be sent to; loopback is the one
            # address all of them accept on.
            ("0.0.0.0", "http://127.0.0.1:8001"),
            # The IPv6 wildcard answers on [::1] wherever it binds; 127.0.0.1
            # reaches it only where the host maps IPv4 onto IPv6 sockets.
            ("::", "http://[::1]:8001"),
            # An IPv6 literal has to be bracketed or the port is unreadable.
            ("::1", "http://[::1]:8001"),
            # A zone id reaches a URL percent-encoded (RFC 6874 ``%25``); a
            # bare ``%`` in a bracketed host is not a valid escape.
            ("fe80::1%eth0", "http://[fe80::1%25eth0]:8001"),
            ("fe80::1%25eth0", "http://[fe80::1%25eth0]:8001"),
            # A named interface is that interface, not loopback.
            ("10.0.0.5", "http://10.0.0.5:8001"),
        ],
    )
    def test_the_url_is_the_address_the_listener_holds(self, bind: str, expected: str) -> None:
        assert cli.dashboard_url(bind, 8001) == expected

    def test_the_probe_decodes_the_zone_id_the_url_carries(self) -> None:
        """The socket wants the zone itself; the URL carries ``%25``."""
        candidates, port = cli._probe_candidates(cli.dashboard_url("fe80::1%eth0", 8001))
        assert candidates == ("fe80::1%eth0",)
        assert port == 8001

    def test_open_reads_the_bind_environment(self, monkeypatch: Any) -> None:
        opened: list[str] = []
        monkeypatch.setenv("RECOVERAGE_BIND", "10.0.0.5")
        monkeypatch.setenv("RECOVERAGE_PORT", "9100")
        _listening_open(monkeypatch)
        monkeypatch.setattr("recoverage.cli.open_browser", lambda url: opened.append(url) or True)
        result = runner.invoke(app, ["open"])
        assert result.exit_code == 0
        assert opened == ["http://10.0.0.5:9100"]

    def test_open_bind_flag_beats_the_environment(self, monkeypatch: Any) -> None:
        opened: list[str] = []
        monkeypatch.setenv("RECOVERAGE_BIND", "10.0.0.5")
        _listening_open(monkeypatch)
        monkeypatch.setattr("recoverage.cli.open_browser", lambda url: opened.append(url) or True)
        result = runner.invoke(app, ["open", "--bind", "127.0.0.1"])
        assert result.exit_code == 0
        assert opened == ["http://127.0.0.1:8001"]

    def test_open_refuses_an_unbindable_address(self, monkeypatch: Any) -> None:
        """The same floor `serve` applies to --bind, through the same reader."""
        opened: list[str] = []
        monkeypatch.setattr("recoverage.cli.open_browser", lambda url: opened.append(url) or True)
        result = runner.invoke(app, ["open", "--bind", "10.0.0.5:80"])
        assert result.exit_code == 2
        assert opened == []
        assert "--bind" in result.output

    def test_open_refuses_an_invalid_bind_environment(self, monkeypatch: Any) -> None:
        monkeypatch.setenv("RECOVERAGE_BIND", "0.0.0.0\x7f")
        result = runner.invoke(app, ["open"])
        assert result.exit_code == 2
        assert "RECOVERAGE_BIND" in result.output


class TestBrowserOpenerSelection:
    """`open_browser` names the opener each host owns, by capability.

    Three systems need a command of their own: macOS's `open` is the name of
    its LaunchServices client and Windows has only ``cmd /c start``. Every other
    POSIX host takes ``xdg-open``, which is what the freedesktop.org systems
    ship and what the BSDs and Solaris carry too.  The table used to key the
    POSIX arm on ``system == "Linux"``, so any other POSIX host dropped to
    ``webbrowser.open`` and lost the detached session, the bounded wait and the
    reap :func:`_open_and_reap` exists to do — the one thing on this path that
    keeps a hung opener off ``serve``'s startup.

    The dispatch reads ``os.name`` for the POSIX arm and the OS NAME for the two
    systems whose opener differs, so this runs the whole table on every
    platform instead of asserting only the answer that platform's runner gives.
    """

    def _opened(
        self, monkeypatch: Any, system: str, os_name: str | None = None
    ) -> tuple[list[list[str]], list[str]]:
        """Return (argv handed to the detached opener, urls webbrowser got)."""
        launched: list[list[str]] = []
        fallback: list[str] = []

        def record_opener(url: str, args: list[str]) -> bool:
            launched.append(list(args))
            return True

        def record_webbrowser(url: str) -> bool:
            fallback.append(url)
            return True

        monkeypatch.setattr(cli.platform, "system", lambda: system)
        if os_name is not None:
            monkeypatch.setattr(cli.os, "name", os_name)
        monkeypatch.setattr(cli, "_open_and_reap", record_opener)
        monkeypatch.setattr(cli.webbrowser, "open", record_webbrowser)
        assert cli.open_browser("http://127.0.0.1:8001/") is True
        return launched, fallback

    def test_macos_take_the_launchservices_client(self, monkeypatch: Any) -> None:
        launched, fallback = self._opened(monkeypatch, "Darwin")
        assert launched == [["open", "http://127.0.0.1:8001/"]]
        assert fallback == []

    def test_windows_takes_cmd_start(self, monkeypatch: Any) -> None:
        """The empty argument is ``start``'s title, not a stray: without it the
        URL is read as the window title and no browser opens.  The URL rides
        double-quoted because ``cmd /c`` re-parses its tail: an unquoted
        ``&`` in a URL would run a second command."""
        launched, fallback = self._opened(monkeypatch, "Windows", os_name="nt")
        assert launched == [["cmd", "/c", "start", "", '"http://127.0.0.1:8001/"']]
        assert fallback == []

    @pytest.mark.parametrize("system", ["Linux", "FreeBSD", "OpenBSD", "NetBSD", "SunOS"])
    def test_every_posix_host_takes_xdg_open(self, monkeypatch: Any, system: str) -> None:
        """The regression: a POSIX host that is not Linux took ``webbrowser``,
        which neither detaches nor reaps, so the opener's abandonment paths
        never ran and the log line naming a failed opener could not exist."""
        launched, fallback = self._opened(monkeypatch, system, os_name="posix")
        assert launched == [["xdg-open", "http://127.0.0.1:8001/"]]
        assert fallback == []

    @pytest.mark.parametrize(
        "url",
        [
            'http://127.0.0.1:8001/"&calc&"',
            "http://127.0.0.1:8001/\ncalc",
            "http://127.0.0.1:8001/\rcalc",
        ],
    )
    def test_windows_refuses_a_url_cmd_could_break_out_of(
        self, monkeypatch: Any, url: str, caplog: Any
    ) -> None:
        """``cmd`` has no in-token escape for a quote: each ``"`` toggles its
        quote depth (and the backslash ``list2cmdline`` adds is invisible to
        it), so an embedded quote can put a following ``&`` at depth zero and
        run a second command.  The opener refuses such a URL instead of
        spelling an escape that does not exist; ``dashboard_url`` output
        (a validated bind and an int port) never carries one."""
        import logging

        launched: list[list[str]] = []

        def record_opener(opener_url: str, args: list[str]) -> bool:
            launched.append(list(args))
            return True

        monkeypatch.setattr(cli.platform, "system", lambda: "Windows")
        monkeypatch.setattr(cli.os, "name", "nt")
        monkeypatch.setattr(cli, "_open_and_reap", record_opener)
        with caplog.at_level(logging.WARNING, logger="recoverage"):
            assert cli.open_browser(url) is False
        assert launched == []
        assert "quote or control" in caplog.text

    def test_a_host_with_no_shell_convention_still_reaches_webbrowser(
        self, monkeypatch: Any
    ) -> None:
        launched, fallback = self._opened(monkeypatch, "Java", os_name="nt")
        assert launched == []
        assert fallback == ["http://127.0.0.1:8001/"]

    def test_a_wedged_webbrowser_open_is_bounded(self, monkeypatch: Any, caplog: Any) -> None:
        """A driver that never returns must not park the opener forever.

        ``webbrowser.open`` takes no timeout, so the call runs on a worker
        joined to :data:`_BROWSER_OPEN_TIMEOUT_SECONDS` on the clock seam;
        past the bound the opener answers "no browser launched" with a
        warning naming the bound instead of hanging the deferred opener.
        """
        import logging
        import threading

        release = threading.Event()

        def wedged(url: str) -> bool:
            release.wait(timeout=30)
            return True

        monkeypatch.setattr(cli.webbrowser, "open", wedged)
        monkeypatch.setattr(cli, "_BROWSER_OPEN_TIMEOUT_SECONDS", 0.2)
        try:
            with caplog.at_level(logging.WARNING, logger="recoverage"):
                assert cli._webbrowser_open("http://127.0.0.1:8001/") is False
        finally:
            release.set()
        assert "did not return within" in caplog.text

    def test_a_webbrowser_open_result_and_error_pass_through(self, monkeypatch: Any) -> None:
        monkeypatch.setattr(cli.webbrowser, "open", lambda url: True)
        assert cli._webbrowser_open("http://127.0.0.1:8001/") is True
        monkeypatch.setattr(cli.webbrowser, "open", lambda url: False)
        assert cli._webbrowser_open("http://127.0.0.1:8001/") is False

        def boom(url: str) -> bool:
            raise RuntimeError("driver exploded")

        monkeypatch.setattr(cli.webbrowser, "open", boom)
        with pytest.raises(RuntimeError, match="driver exploded"):
            cli._webbrowser_open("http://127.0.0.1:8001/")

    def test_wedged_webbrowser_workers_are_capped(self, monkeypatch: Any, caplog: Any) -> None:
        """Abandoned wedged workers must not accumulate without bound.

        A driver stuck in a C call cannot be killed, so each timeout
        strands its daemon worker — and the closure holding its URL —
        for the process's life.  Past ``_BROWSER_WEDGED_MAX`` live
        wedged workers the opener spawns nothing more, and a worker
        discards itself when the wedged call finally returns.
        """
        import logging
        import threading

        release = threading.Event()
        spawned: list[threading.Thread] = []

        def wedged(url: str) -> bool:
            spawned.append(threading.current_thread())
            release.wait(timeout=30)
            return True

        monkeypatch.setattr(cli.webbrowser, "open", wedged)
        monkeypatch.setattr(cli, "_BROWSER_OPEN_TIMEOUT_SECONDS", 0.05)
        monkeypatch.setattr(cli, "_BROWSER_WEDGED_MAX", 2)
        try:
            assert cli._webbrowser_open("http://127.0.0.1:8001/") is False
            assert cli._webbrowser_open("http://127.0.0.1:8001/") is False
            with caplog.at_level(logging.WARNING, logger="recoverage"):
                assert cli._webbrowser_open("http://127.0.0.1:8001/") is False
            assert len(spawned) == 2
            assert "refusing to strand another thread" in caplog.text
        finally:
            release.set()
            for thread in spawned:
                thread.join(timeout=5)
        assert cli._wedged_worker_count() == 0

    def test_posix_opener_passes_no_creationflags(self, monkeypatch: Any) -> None:
        """Popen raises ValueError for non-zero creationflags off Windows, so
        passing it unconditionally would crash open_browser on every POSIX host."""
        seen: dict[str, Any] = {}

        class FakeProc:
            def wait(self, timeout: float = 0) -> int:
                return 0

        def fake_popen(args: list[str], **kwargs: Any) -> FakeProc:
            seen.update(kwargs)
            return FakeProc()

        monkeypatch.setattr(cli.os, "name", "posix")
        monkeypatch.setattr(cli.subprocess, "Popen", fake_popen)
        assert cli._open_and_reap("http://127.0.0.1:8001/", ["xdg-open", "http://127.0.0.1:8001/"])
        assert "creationflags" not in seen
        assert seen.get("start_new_session") is True


class TestServeServerWiring:
    def _capture_security(self, monkeypatch: Any) -> dict[str, Any]:
        """Run ``serve`` without a listener or a db watcher, and hand back the
        keywords it installed the security policy with.

        ``configure_security`` is called once, so the last call is the one
        ``serve`` finished with.
        """
        from recoverage.server import app as server_app

        installed: dict[str, Any] = {}
        monkeypatch.setattr("recoverage.api._ensure_db_watcher", lambda: None)
        monkeypatch.setattr(
            "recoverage.server.configure_security",
            lambda **kwargs: installed.update(kwargs),
        )
        monkeypatch.setattr(type(server_app), "run", lambda self, **kwargs: _listen_once(**kwargs))
        return installed

    def test_the_installed_allowlist_is_what_the_server_is_configured_with(
        self, monkeypatch: Any
    ) -> None:
        """The CORS allowlist reaches the server as the RESOLVED list.

        The flag is ``None`` whenever ``--cors-origin`` is absent, which is the
        default and every ``RECOVERAGE_CORS_ORIGIN``-only deployment, and both
        ``configure_security`` (``list(...)``) and ``active_config``
        (``",".join(...)``) iterate what they are handed: passing the raw
        option terminated ``serve`` with a TypeError before the listener ever
        bound.  The resolved list is the normalized one the request-path
        matcher compares against, so anything else installs a different
        allowlist than the banner reports.
        """
        captured = self._capture_security(monkeypatch)

        result = runner.invoke(
            app,
            [
                "serve",
                "--no-open",
                "--port",
                "8123",
                "--cors",
                "--cors-origin",
                "http://EXAMPLE.com:5173",
            ],
        )
        assert result.exit_code == 0
        assert captured["cors_allowed_origins"] == ["http://example.com:5173"]
        assert "cors_origin=http://example.com:5173" in result.output

    def test_no_cors_origin_leaves_an_empty_allowlist_not_none(self, monkeypatch: Any) -> None:
        """CORS off is the default and must install an empty LIST: the matcher
        is handed None for the flag's absence today, which nothing downstream
        can iterate."""
        from recoverage.server import app as server_app

        captured: list[dict[str, Any]] = []
        monkeypatch.setattr("recoverage.api._ensure_db_watcher", lambda: None)
        monkeypatch.setattr(
            "recoverage.server.configure_security",
            lambda **kwargs: captured.append(kwargs),
        )
        monkeypatch.setattr(type(server_app), "run", lambda self, **kwargs: _listen_once(**kwargs))

        result = runner.invoke(app, ["serve", "--no-open", "--port", "8123"])
        assert result.exit_code == 0
        assert captured[-1]["cors_allowed_origins"] == []
        assert "cors_origin=none" in result.output

    def test_run_gets_threaded_server_and_bounded_handler(self, monkeypatch: Any) -> None:
        """serve must wire the threaded server class AND the request handler
        carrying the per-connection socket deadline.  ThreadingMixIn caps
        neither threads nor connections; without the handler's timeout, a
        silent peer (crashed laptop, dropped NAT mapping) or an SSE client
        that stops reading pins its handler thread forever."""
        from recoverage.server import app as server_app

        captured: dict[str, Any] = {}

        monkeypatch.setattr("recoverage.api._ensure_db_watcher", lambda: None)

        def capture_run(self: Any, **kwargs: Any) -> None:
            captured.update(kwargs)

        # Instance-level monkeypatch breaks bottle: Bottle.__setattr__ rejects
        # re-setting a name once it exists in the instance dict (plugin
        # conflict guard), so patch the class method instead.
        monkeypatch.setattr(type(server_app), "run", capture_run)
        result = runner.invoke(app, ["serve", "--no-open", "--port", "8123"])
        assert result.exit_code == 0
        assert captured["server_class"] is devserver._ThreadingWSGIServer
        assert captured["server_class"].daemon_threads is True
        assert captured["handler_class"] is devserver._KeepAliveRequestHandler
        handler = captured["handler_class"]
        assert issubclass(handler, devserver._QuietTimeoutRequestHandler)
        assert handler.timeout == devserver._CLIENT_SOCKET_TIMEOUT_SECONDS > 0

    def test_the_installed_cors_allowlist_is_the_normalized_one(self, monkeypatch: Any) -> None:
        """The request path normalizes the Origin it is given and compares it
        to the installed list, so the list has to be the normalized one. A raw
        ``--cors-origin`` entry stores a spelling no browser sends: the host
        keeps its case, and a scheme-default port is kept where the reducer
        drops it, so a request from the page the entry was written for is
        refused by the very entry that allows it.
        """
        installed = self._capture_security(monkeypatch)
        result = runner.invoke(
            app,
            [
                "serve",
                "--no-open",
                "--port",
                "8123",
                "--cors",
                "--cors-origin",
                "http://App.test:80",
            ],
        )
        assert result.exit_code == 0
        assert installed["cors_enabled"] is True
        assert installed["cors_allowed_origins"] == ["http://app.test"]
        # The banner reports the same list, so it cannot name an allowlist the
        # request path does not match against.
        assert "cors_origin=http://app.test" in result.output

    def test_served_over_http_1_1_so_the_browser_reuses_the_connection(self) -> None:
        """The handler must speak HTTP/1.1.

        wsgiref is HTTP/1.0 and answers one request per connection, so
        loading the dashboard paid a TCP handshake for the shell and its assets,
        the targets list and the data payload.  Keep-alive only exists under
        1.1, and the preamble comes from the ServerHandler subclass, not the
        request handler, so both are pinned here.
        """

        assert devserver._KeepAliveRequestHandler.protocol_version == "HTTP/1.1"

    def test_serve_installs_the_normalized_allowlist_and_a_keep_alive_handler(
        self, monkeypatch: Any
    ) -> None:
        """The request-path allowlist is what `_allowed_origins` installed.

        `serve` resolved the operator's spelling into `resolved.cors_origins`
        and then installed the `--cors-origin` flag beside it, so the entry the
        matcher compared against was the one the operator typed rather than the
        one that was validated, and it was None outright whenever the origins
        came from RECOVERAGE_CORS_ORIGIN: a server that answers every
        cross-origin read with a 403 while the banner and `recoverage config`
        print a populated allowlist.  The flag is the input, the resolved list
        is the installation, and the two are not the same value.

        Named for the case its sibling below cannot reach: an operator's
        spelling that NEEDS normalizing. Every input in that one is already
        lowercase with an explicit port, so only this proves the install
        normalizes rather than passing the flag through.
        """
        from recoverage import server as server_mod
        from recoverage.server import app as server_app

        monkeypatch.setattr("recoverage.api._ensure_db_watcher", lambda: None)
        monkeypatch.setattr(type(server_app), "run", lambda self, **kwargs: None)
        result = runner.invoke(
            app,
            ["serve", "--no-open", "--port", "8123", "--cors", "--cors-origin", "http://A.test:80"],
        )
        assert result.exit_code == 0, result.output
        assert server_mod.cors_enabled() is True
        # The stored entry is compared as a request's Origin is normalized, so
        # it must be the normalized spelling of what the operator wrote: the
        # raw flag spelled `http://A.test:80` matches no request at all, and a
        # browser's Origin for that page is `http://a.test`.
        assert server_mod.cors_allowed_origins() == ("http://a.test",)

    @pytest.mark.parametrize(
        ("flag", "environment", "expected"),
        [
            (["--cors", "--cors-origin", "http://a.test:5173"], None, ["http://a.test:5173"]),
            (["--cors"], "http://b.test:5173", ["http://b.test:5173"]),
            (["--cors"], None, []),
        ],
    )
    def test_the_installed_cors_allowlist_comes_from_the_flag_or_the_env(
        self,
        flag: list[str],
        environment: str | None,
        expected: list[str],
        monkeypatch: Any,
    ) -> None:
        """`serve` must install the RESOLVED allowlist, not the raw flag.

        The flag is `None` whenever it was not given, so passing it straight
        to `configure_security` raised `TypeError` on every `serve` at all,
        and where it did not, an allowlist named only by
        `RECOVERAGE_CORS_ORIGIN` was never installed: the server came up with
        an empty list and refused precisely the reads the entry was written
        for, which is the outcome the setting exists to prevent.
        """
        from recoverage import server as srv

        monkeypatch.setattr("recoverage.api._ensure_db_watcher", lambda: None)
        monkeypatch.setattr(type(srv.app), "run", lambda self, **kwargs: None)
        if environment is None:
            monkeypatch.delenv("RECOVERAGE_CORS_ORIGIN", raising=False)
        else:
            monkeypatch.setenv("RECOVERAGE_CORS_ORIGIN", environment)
        result = runner.invoke(app, ["serve", "--no-open", "--port", "8123", *flag])
        assert result.exit_code == 0, result.output
        assert expected == list(srv.cors_allowed_origins())

    @pytest.mark.parametrize(
        "error", [TimeoutError("timed out"), ConnectionResetError("peer gone")]
    )
    def test_a_dead_connection_closes_without_a_traceback(
        self, error: BaseException, caplog: pytest.LogCaptureFixture
    ) -> None:
        """An idle keep-alive peer must not print a socketserver traceback.

        The readline that reads the NEXT request runs under the 15s idle
        deadline, so every browser tab that sat still tripped it, and
        socketserver prints a full traceback for anything escaping ``handle()``.
        The dashboard was working; the log was a dozen lines of noise per tab.

        Swallowed is not silent, though: the same read carries a client that
        opened a connection, sent no request line and sat on the deadline, and
        an operator watching ``connections.open`` climb had nothing anywhere
        that named it.  One DEBUG line per close, naming the peer and which
        close it was, is the whole cost.
        """
        handler = devserver._KeepAliveRequestHandler.__new__(devserver._KeepAliveRequestHandler)
        handler.client_address = ("198.51.100.7", 51234)

        class _DeadRFile:
            def readline(self, limit: int) -> bytes:
                raise error

        handler.rfile = _DeadRFile()  # type: ignore[assignment]
        with caplog.at_level(logging.DEBUG, logger="recoverage"):
            handler.handle()  # must return, not raise
        lines = [r.getMessage() for r in caplog.records if r.levelno == logging.DEBUG]
        assert len(lines) == 1, lines
        assert "198.51.100.7" in lines[0]

    def test_a_close_on_a_handler_without_a_peer_still_logs(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """The line must not be the thing that raises.

        A handler built without the socket setup (a test, anything reaching
        ``handle`` directly) has no ``client_address``, and reading it blind
        turned a close into an ``AttributeError`` out of a log call.
        """
        handler = devserver._KeepAliveRequestHandler.__new__(devserver._KeepAliveRequestHandler)

        class _DeadRFile:
            def readline(self, limit: int) -> bytes:
                raise TimeoutError("timed out")

        handler.rfile = _DeadRFile()  # type: ignore[assignment]
        with caplog.at_level(logging.DEBUG, logger="recoverage"):
            handler.handle()
        assert any("unknown peer" in r.getMessage() for r in caplog.records)

    def test_a_served_request_still_walks_the_loop(self) -> None:
        """The quiet close must not swallow the loop: a real request line is
        read, dispatched, and the next one read until the peer stops sending."""
        served: list[str] = []
        handler = devserver._KeepAliveRequestHandler.__new__(devserver._KeepAliveRequestHandler)
        lines = [b"GET /a HTTP/1.1\r\n\r\n", b"GET /b HTTP/1.1\r\n\r\n", b""]

        class _RFile:
            def readline(self, limit: int) -> bytes:
                return lines.pop(0) if lines else b""

        def parse_request() -> bool:
            served.append(handler.raw_requestline.split()[1].decode())
            handler.close_connection = False  # the response was framed
            return True

        handler.rfile = _RFile()  # type: ignore[assignment]
        handler.connection = _FakeConnection()  # type: ignore[assignment]
        handler.parse_request = parse_request  # type: ignore[method-assign]
        handler._run_wsgi = lambda: None  # type: ignore[method-assign]
        handler.handle()
        assert served == ["/a", "/b"]


class _FakeConnection:
    """Just enough socket for the keep-alive loop's settimeout calls."""

    def __init__(self) -> None:
        self.timeouts: list[float] = []

    def settimeout(self, value: float) -> None:
        self.timeouts.append(value)


class TestResponseFraming:
    """Which responses may leave the connection open after them.

    A response with neither Content-Length nor Transfer-Encoding ends only
    when the socket does.  Under HTTP/1.1 the client would read straight into
    the next response, so the streamed /api/events has to close the
    connection it finishes on.
    """

    @staticmethod
    def _framed(headers: dict[str, str], status: str = "200 OK", method: str = "GET") -> bool:
        from wsgiref.headers import Headers

        handler = devserver._KeepAliveServerHandler.__new__(devserver._KeepAliveServerHandler)
        handler.headers = Headers()
        for name, value in headers.items():
            handler.headers[name] = value
        handler.status = status
        handler.environ = {"REQUEST_METHOD": method}
        return handler._response_is_framed()

    def test_content_length_keeps_the_connection(self) -> None:
        assert self._framed({"Content-Length": "12"})

    def test_chunked_keeps_the_connection(self) -> None:
        assert self._framed({"Transfer-Encoding": "chunked"})

    def test_header_name_case_does_not_decide(self) -> None:
        assert self._framed({"content-length": "12"})

    def test_unframed_body_closes_the_connection(self) -> None:
        assert not self._framed({"Content-Type": "text/event-stream"})

    def test_bodyless_status_needs_no_length(self) -> None:
        assert self._framed({}, status="304 Not Modified")
        assert self._framed({}, status="204 No Content")

    def test_head_response_needs_no_length(self) -> None:
        assert self._framed({}, method="HEAD")


#: The armed-opener delay ``serve`` schedules the callback behind.  The
#: cancellation tests join the timer, and ``_watch_for_opener_probe`` checks the
#: production constant against this value rather than trusting it: a rename or a
#: retune then fails loudly there instead of leaving every run green for the
#: wrong reason.
_OPEN_DELAY = 0.5


def _watch_for_opener_probe(monkeypatch: Any) -> tuple[list[str], list[Any]]:
    """Record real timers and their connection probes, refusing every connection."""
    import recoverage.cli as cli

    assert cli._BROWSER_OPEN_DELAY_SECONDS == _OPEN_DELAY
    attempted: list[str] = []
    timers: list[Any] = []
    real_timer = clock.Timer

    def timer(*args: Any, **kwargs: Any) -> clock.Timer:
        created = real_timer(*args, **kwargs)
        timers.append(created)
        return created

    def refuse(address: Any, timeout: Any = None) -> Any:
        attempted.append(f"{address[0]}:{address[1]}")
        raise OSError("nothing is listening")

    monkeypatch.setattr(cli.clock, "Timer", timer)
    monkeypatch.setattr(cli.socket, "create_connection", refuse)
    monkeypatch.setattr(cli, "_OPEN_LISTEN_WAIT_SECONDS", 0.0)
    return attempted, timers


def _assert_cancelled_opener(
    attempted: list[str], timers: list[Any], opened: list[str], why: str
) -> None:
    """Join the real opener so an unscheduled callback cannot hide a missed cancel."""
    assert len(timers) == 1, f"{why}: serve did not arm exactly one opener"
    timers[0].join(timeout=_OPEN_DELAY + 5)
    assert not timers[0].is_alive(), f"{why}: the opener thread did not exit"
    assert not attempted, f"{why}: the opener callback ran its probe ({attempted})"
    assert opened == [], f"{why}: the cancelled opener still opened a tab"


class TestDeferredOpenerIsArmedAtAll:
    """The positive control the cancellation cases need in order to mean anything.

    Every case below asserts the opener callback did NOT run.  That is a real
    statement only if the instrument reading it works at all, or the absence is
    indistinguishable from an instrument that silently never observed anything
    — and then the five cases beside it could pass against a ``serve`` that
    armed no timer, or against one whose ``finally`` never cancelled.

    So the instrument is proved in the opposite direction: the callback is
    driven directly here, and the recording it relies on is shown to fire.
    """

    def test_a_clean_exit_also_cancels_the_opener(self, monkeypatch: Any) -> None:
        """The ordinary return, which none of the five error paths reaches.

        They cover a bind failure, Ctrl+C, a listener that raised, a watcher
        that failed to start and a stop signal.  A ``serve`` that runs to a
        normal return has no handler to go through and so no place to prove
        itself, and it is the path a deployment actually takes.
        """
        from recoverage.server import app as server_app

        monkeypatch.setattr("recoverage.api._ensure_db_watcher", lambda: None)
        opened: list[str] = []
        monkeypatch.setattr("recoverage.cli.open_browser", lambda url: opened.append(url) or True)
        attempted, timers = _watch_for_opener_probe(monkeypatch)

        # A listener that stands in for the accept loop and returns at once, so
        # serve() completes normally and its finally has a timer to cancel.
        monkeypatch.setattr(type(server_app), "run", lambda self, **kwargs: None)
        result = runner.invoke(app, ["serve", "--port", "8123"])
        assert result.exit_code == 0, result.output

        _assert_cancelled_opener(attempted, timers, opened, "a clean exit")

    def test_an_uncancelled_opener_really_does_probe(self, monkeypatch: Any) -> None:
        """An uncancelled real timer probes and fails the cancellation assertion."""
        import recoverage.cli as cli

        attempted, timers = _watch_for_opener_probe(monkeypatch)
        opened: list[str] = []
        monkeypatch.setattr(cli, "open_browser", lambda url: opened.append(url) or True)

        timer = cli.clock.Timer(0, cli._open_when_listening, args=("http://127.0.0.1:8123",))
        timer.start()
        with pytest.raises(AssertionError, match="callback ran its probe"):
            _assert_cancelled_opener(attempted, timers, opened, "an uncancelled timer")

        assert attempted == ["127.0.0.1:8123"], attempted
        assert opened == [], "the opener opened a tab at an address that refused the probe"


class TestServeRefusalsAreJsonEnvelopes:
    """`serve` has no --json flag, so `-o json` is its structured mode.

    A refusal answered in prose beside a JSON request is the mix-up the
    config preflight already avoids for the same bind gate; serve itself
    went through bare _secho, so a script reading the last stderr line as
    the error object got a sentence.
    """

    def test_remote_bind_refusal_is_an_envelope(self, monkeypatch: Any) -> None:
        monkeypatch.delenv("RECOVERAGE_ALLOW_REMOTE", raising=False)
        monkeypatch.delenv("RECOVERAGE_TOKEN", raising=False)
        result = runner.invoke(app, ["-o", "json", "serve", "--bind", "0.0.0.0", "--no-open"])
        assert result.exit_code == 1
        assert result.stdout == ""
        assert _error_body(result)["kind"] == "failure"

    def test_missing_project_refusal_is_the_only_stderr_line(
        self, monkeypatch: Any, tmp_path: Path
    ) -> None:
        """A preflight refusal prints nothing before the envelope.

        The coverage source used to resolve after the token line (stdout),
        the warnings (stderr) and the ``Starting`` log line, so a JSON
        script got three streams' worth of prose beside the one object it
        asked for, and a text-mode operator was told auth was enabled for
        a server that never started. Resolving it in preflight keeps the
        refusal the only output on either stream.
        """
        monkeypatch.chdir(tmp_path)
        monkeypatch.delenv("RECOVERAGE_SNAPSHOTS", raising=False)
        monkeypatch.setenv("RECOVERAGE_TOKEN", "test-token-1234567890-abcdefghijkl")
        result = runner.invoke(app, ["-o", "json", "serve", "--port", "8001", "--no-open"])
        assert result.exit_code == 2, result.output
        assert result.stdout == ""
        lines = [line for line in result.stderr.splitlines() if line.strip()]
        assert len(lines) == 1, result.stderr
        assert _error_body(result)["kind"] == "usage"

    def test_bind_failure_is_an_envelope(self, monkeypatch: Any) -> None:
        import socket

        monkeypatch.setattr("recoverage.api._ensure_db_watcher", lambda: None)
        monkeypatch.setattr("recoverage.cli.open_browser", lambda url: True)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            sock.listen(1)
            port = sock.getsockname()[1]
            result = runner.invoke(
                app, ["-o", "json", "serve", "--port", str(port), "--bind", "127.0.0.1"]
            )
        assert result.exit_code == 1
        error = _error_body(result)
        assert error["kind"] == "failure"
        assert "already running" in error["hint"]


class TestServeBindFailure:
    def test_bind_failure_does_not_open_browser(self, monkeypatch: Any) -> None:
        """A bind failure (port already in use) must cancel the deferred
        browser opener: no tab at a dead port, and the CLI exits promptly
        instead of waiting on the opener thread at interpreter shutdown.

        Prompt exit is a work counter here, not a wall clock: the previous
        ``time.monotonic() - start < 5`` judged a loaded machine, so the
        same unchanged build failed under load and a slow exit under 5 s
        passed.  ``_assert_cancelled_opener`` joins the real timer with a
        bounded wait and asserts it is dead, so an exit that stranded the
        opener thread fails there on the scheduling fact alone.
        """
        import socket

        monkeypatch.setattr("recoverage.api._ensure_db_watcher", lambda: None)
        opened: list[str] = []
        monkeypatch.setattr("recoverage.cli.open_browser", lambda url: opened.append(url) or True)
        attempted, timers = _watch_for_opener_probe(monkeypatch)

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            sock.listen(1)
            port = sock.getsockname()[1]
            result = runner.invoke(app, ["serve", "--port", str(port), "--bind", "127.0.0.1"])

        assert result.exit_code == 1
        # One message, not either of two: accepting "already running" OR
        # "Failed to start server" passes a report that names the wrong
        # failure (or is the project-not-found banner from an earlier exit).
        assert "Failed to start server" in result.output, result.output
        assert "already running" in result.output, result.output
        _assert_cancelled_opener(attempted, timers, opened, "a bind failure")


class TestServeKeyboardInterrupt:
    def test_ctrl_c_exits_cleanly(self, monkeypatch: Any) -> None:
        """Ctrl+C is the documented stop mechanism ("Stop: Ctrl+C"): serve
        must exit 0 quietly instead of unwinding a KeyboardInterrupt
        traceback out of wsgiref's accept loop."""
        from recoverage.server import app as server_app

        monkeypatch.setattr("recoverage.api._ensure_db_watcher", lambda: None)

        def raise_interrupt(self: Any, **kwargs: Any) -> None:
            raise KeyboardInterrupt

        # Instance-level monkeypatch breaks bottle: Bottle.__setattr__ rejects
        # re-setting a name once it exists in the instance dict (plugin
        # conflict guard), so patch the class method instead.
        monkeypatch.setattr(type(server_app), "run", raise_interrupt)
        result = runner.invoke(app, ["serve", "--no-open", "--port", "8123"])
        assert result.exit_code == 0

    def test_ctrl_c_cancels_deferred_browser_opener(self, monkeypatch: Any) -> None:
        """A Ctrl+C inside the opener's 0.5s scheduling window is a failed
        start: like the bind-failure path, it must cancel the timer so no
        browser tab opens pointing at a port that was never served."""

        from recoverage.server import app as server_app

        monkeypatch.setattr("recoverage.api._ensure_db_watcher", lambda: None)
        opened: list[str] = []
        monkeypatch.setattr("recoverage.cli.open_browser", lambda url: opened.append(url) or True)
        attempted, timers = _watch_for_opener_probe(monkeypatch)

        def raise_interrupt(self: Any, **kwargs: Any) -> None:
            raise KeyboardInterrupt

        monkeypatch.setattr(type(server_app), "run", raise_interrupt)
        result = runner.invoke(app, ["serve", "--port", "8123"])
        assert result.exit_code == 0
        _assert_cancelled_opener(attempted, timers, opened, "a Ctrl+C exit")

    def test_an_unexpected_exit_cancels_the_deferred_browser_opener(self, monkeypatch: Any) -> None:
        """The one exit path the two handlers above missed.

        Anything else out of the listener (an OverflowError from socket.bind()
        on an address outside the port range, the RuntimeError a server with no
        WSGI app installed raises) unwinds with the deferred opener still
        armed, so half a second after the traceback a tab opens on a port
        nothing is listening on.
        """

        from recoverage.server import app as server_app

        monkeypatch.setattr("recoverage.api._ensure_db_watcher", lambda: None)
        opened: list[str] = []
        monkeypatch.setattr("recoverage.cli.open_browser", lambda url: opened.append(url) or True)
        attempted, timers = _watch_for_opener_probe(monkeypatch)

        def blow_up(self: Any, **kwargs: Any) -> None:
            raise OverflowError("port too large")

        monkeypatch.setattr(type(server_app), "run", blow_up)
        result = runner.invoke(app, ["serve", "--port", "8123"])
        # `!= 0` also passes exit 2 from an unrelated preflight (missing
        # project, bad flag) that never reached the listener: the planted
        # OverflowError must surface, not be swallowed into a clean code.
        assert result.exit_code == 1, (result.output, result.exception)
        assert isinstance(result.exception, OverflowError), result.exception
        _assert_cancelled_opener(attempted, timers, opened, "a listener that raised out of run()")

    def test_a_failed_watcher_start_cancels_the_deferred_browser_opener(
        self, monkeypatch: Any
    ) -> None:
        """A startup step BETWEEN the armed opener and the listener is a failed
        start too.

        The DB watcher thread and the cache warm-up thread start after the
        timer is armed, and each raises RuntimeError under thread exhaustion.
        While they sat outside the try, such a raise unwound past the finally,
        so half a second after the traceback a tab opened on a port nothing
        was listening on — the outcome the surrounding comment claimed the
        finally covered.
        """

        from recoverage.server import app as server_app

        def no_watcher() -> None:
            raise RuntimeError("can't start new thread")

        monkeypatch.setattr("recoverage.api._ensure_db_watcher", no_watcher)
        opened: list[str] = []
        monkeypatch.setattr("recoverage.cli.open_browser", lambda url: opened.append(url) or True)
        attempted, timers = _watch_for_opener_probe(monkeypatch)

        # The listener must never be reached: the watcher start raises first.
        def blow_up(self: Any, **kwargs: Any) -> None:
            raise AssertionError("the listener should not have started")

        monkeypatch.setattr(type(server_app), "run", blow_up)
        result = runner.invoke(app, ["serve", "--port", "8123"])
        assert result.exit_code == 1, (result.output, result.exception)
        assert isinstance(result.exception, RuntimeError), result.exception
        assert "can't start new thread" in str(result.exception)
        _assert_cancelled_opener(attempted, timers, opened, "a watcher that failed to start")


class TestServeStopSignal:
    """SIGTERM is how a deployment stops the server; Ctrl+C is not.

    ``systemctl stop``, ``docker stop`` and a pod eviction all send SIGTERM,
    whose default disposition kills the process where it stands: the accept
    loop never unwinds, ``serve``'s ``finally`` never runs, and every
    request in flight is cut mid-body.  The stop handler turns it into the
    same path the keystroke already takes.
    """

    def test_sigterm_handler_is_installed_while_serving(self, monkeypatch: Any) -> None:
        import signal

        from recoverage.server import app as server_app

        monkeypatch.setattr("recoverage.api._ensure_db_watcher", lambda: None)
        installed: list[Any] = []

        def record_and_interrupt(self: Any, **kwargs: Any) -> None:
            installed.append(signal.getsignal(signal.SIGTERM))
            raise KeyboardInterrupt

        monkeypatch.setattr(type(server_app), "run", record_and_interrupt)
        result = runner.invoke(app, ["serve", "--no-open", "--port", "8123"])

        assert result.exit_code == 0
        assert installed and installed[0] is not signal.getsignal(signal.SIGTERM), (
            "serve ran with the inherited SIGTERM disposition"
        )

    def test_the_handler_raises_the_path_serve_already_handles(self) -> None:
        """The handler's whole contract: the stop unwinds like Ctrl+C.

        Judged against KeyboardInterrupt, the exception ``serve`` already
        catches, rather than against the exit code: the point is that it
        reaches the existing cleanup and not that it invents a new exit.
        """
        import signal

        from recoverage import cli

        previous = signal.getsignal(signal.SIGTERM)
        restore = cli._stop_on_sigterm()
        try:
            handler = signal.getsignal(signal.SIGTERM)
            assert callable(handler)
            with pytest.raises(KeyboardInterrupt):
                handler(signal.SIGTERM, None)  # type: ignore[operator]
        finally:
            restore()

        assert signal.getsignal(signal.SIGTERM) is previous, "handler not restored"

    @pytest.mark.skipif(
        os.name == "nt",
        reason="Windows cannot deliver SIGTERM: os.kill with anything but "
        "CTRL_C_EVENT/CTRL_BREAK_EVENT calls TerminateProcess, so this kills "
        "the pytest run instead of raising in the handler. The handler's own "
        "contract is still covered above; Windows stops with Ctrl+C.",
    )
    def test_sigterm_cancels_deferred_browser_opener(self, monkeypatch: Any) -> None:
        """Same as the Ctrl+C case: a stop must not leave the armed opener to
        fire half a second later at a port that is no longer served.

        The signal is really delivered (``os.kill`` to this process while the
        stubbed listener stands in for the accept loop), so the test covers
        the whole path: disposition, handler, ``except KeyboardInterrupt``,
        ``finally``.  The handler is process-wide for the duration, and
        ``serve``'s finally restores it.
        """
        import signal

        from recoverage.server import app as server_app

        monkeypatch.setattr("recoverage.api._ensure_db_watcher", lambda: None)
        opened: list[str] = []
        monkeypatch.setattr("recoverage.cli.open_browser", lambda url: opened.append(url) or True)
        attempted, timers = _watch_for_opener_probe(monkeypatch)

        def stop(self: Any, **kwargs: Any) -> None:
            os.kill(os.getpid(), signal.SIGTERM)

        monkeypatch.setattr(type(server_app), "run", stop)
        result = runner.invoke(app, ["serve", "--port", "8123"])
        assert result.exit_code == 0
        _assert_cancelled_opener(attempted, timers, opened, "a stop signal")

    def test_sigterm_restores_the_previous_handler(self, monkeypatch: Any) -> None:
        """The restore runs on the way out of every exit, so a handler is never
        left installed on a process that has stopped serving."""
        import signal

        from recoverage.server import app as server_app

        monkeypatch.setattr("recoverage.api._ensure_db_watcher", lambda: None)
        before = signal.getsignal(signal.SIGTERM)
        monkeypatch.setattr(type(server_app), "run", lambda self, **kwargs: None)
        result = runner.invoke(app, ["serve", "--no-open", "--port", "8123"])

        assert result.exit_code == 0
        assert signal.getsignal(signal.SIGTERM) is before

    def test_every_stop_signal_the_platform_delivers_is_handled(self) -> None:
        """The stop arm covers every signal the platform can actually deliver.

        SIGTERM on POSIX, SIGBREAK on Windows: a signal with no handler stops
        the dashboard the abrupt way this class exists to prevent, and one is
        only the default disposition on a platform that has it. So the set is
        read off the module rather than off this platform's own constants,
        which is the only way the Windows arm is covered from a Linux run.
        """
        import signal

        from recoverage import cli

        expected = [
            getattr(signal, name) for name in ("SIGTERM", "SIGBREAK") if hasattr(signal, name)
        ]
        assert expected, "no stop signal this platform delivers"
        before = {signum: signal.getsignal(signum) for signum in expected}
        restore = cli._stop_on_sigterm()
        try:
            for signum in expected:
                assert signal.getsignal(signum) is not before[signum], f"{signum} left undisposed"
                with pytest.raises(KeyboardInterrupt):
                    signal.getsignal(signum)(signum, None)  # type: ignore[operator]
        finally:
            restore()
        assert {signum: signal.getsignal(signum) for signum in expected} == before

    def test_a_restore_refusal_is_logged_not_raised(self, caplog: Any) -> None:
        """A restore that ``signal.signal`` refuses must not escape.

        The one caller is serve's cleanup tail, whose ``finally`` resumes
        the deferred signals around the restore: a raise here (e.g. a
        restore run off the main thread, where ``signal.signal`` raises
        ``ValueError``) skipped ``_resume_signals`` and stranded the stop
        signals blocked with ``_STOP_DEFERRED`` set — and abandoned every
        arm after the refused one.  Each arm is now attempted, a refusal
        is logged with the signum named, and the handler stays installed
        visibly rather than the mask stranding silently.
        """
        import signal
        import threading

        from recoverage import cli

        previous = signal.getsignal(signal.SIGTERM)
        restore = cli._stop_on_sigterm()
        errors: list[BaseException] = []

        def restore_off_thread() -> None:
            try:
                restore()
            except BaseException as exc:
                errors.append(exc)

        thread = threading.Thread(target=restore_off_thread)
        with caplog.at_level(logging.WARNING, logger="recoverage"):
            thread.start()
            thread.join(timeout=10)
        try:
            assert not thread.is_alive()
            assert errors == [], f"restore raised off the main thread: {errors!r}"
            assert any(
                getattr(r, "log_fields", {}).get("event") == "stop_handler_restore_failed"
                for r in caplog.records
            )
            assert "could not restore" in caplog.text
        finally:
            # The off-thread restore was refused, so the handler is still
            # ours; restore it here on the main thread.
            restore()
        assert signal.getsignal(signal.SIGTERM) is previous


class TestAllowRemoteWithoutRemoteBind:
    """The acknowledgment that does nothing.

    A loopback bind is refused without it and accepts it silently, so an
    operator who exported ``RECOVERAGE_ALLOW_REMOTE=1`` expecting a reachable
    dashboard gets one only this machine can reach.  The only clue otherwise
    is a connection refused from the machine they were serving.
    """

    def test_a_loopback_bind_with_the_acknowledgment_warns(self, monkeypatch: Any) -> None:
        monkeypatch.setenv("RECOVERAGE_ALLOW_REMOTE", "1")
        result = runner.invoke(app, ["config"])

        assert result.exit_code == 0
        assert "allow-remote is set but --bind 127.0.0.1" in result.output

    def test_a_remote_bind_refusal_is_a_json_envelope_in_json_mode(self, monkeypatch: Any) -> None:
        """The `config` preflight refusal is the error, not prose beside JSON.

        The settings go to stdout either way; in JSON mode the refusal must
        still be the one stderr object appended after them, which a script
        reads as the failure rather than as a stray text line.
        """
        monkeypatch.setenv("RECOVERAGE_BIND", "0.0.0.0")
        result = runner.invoke(app, ["-o", "json", "config"])
        assert result.exit_code == 1
        assert json.loads(result.stdout)["bind"] == "0.0.0.0"
        assert _error_body(result)["kind"] == "failure"

    def test_a_remote_bind_with_the_acknowledgment_does_not_warn(self, monkeypatch: Any) -> None:
        monkeypatch.setenv("RECOVERAGE_ALLOW_REMOTE", "1")
        monkeypatch.setenv("RECOVERAGE_BIND", "0.0.0.0")
        monkeypatch.setenv("RECOVERAGE_TOKEN", "test-token-1234567890-abcdefghijkl")
        result = runner.invoke(app, ["config"])

        assert result.exit_code == 0
        assert "is set but --bind" not in result.output

    def test_a_loopback_bind_without_the_acknowledgment_does_not_warn(
        self, monkeypatch: Any
    ) -> None:
        monkeypatch.delenv("RECOVERAGE_ALLOW_REMOTE", raising=False)
        result = runner.invoke(app, ["config"])

        assert result.exit_code == 0
        assert "is set but --bind" not in result.output


def _raise_exit_2(root: Path) -> None:
    """The misconfiguration arm of `_run_regen`, for the failure path."""
    raise typer.Exit(2)


def _raise_keyboard_interrupt(root: Path) -> None:
    """The Ctrl+C arm of `_run_regen`, for the interrupted path."""
    raise KeyboardInterrupt


class TestServeRegenIsCounted:
    """`serve --regen` is a regen the operator has to be able to find afterwards.

    It runs the SAME pipeline `POST /api/regen` runs, in the same long-lived
    process, and it is the only rebuild this process will make on its own, so
    leaving it on the bare CLI wrapper made two failures. The counters were
    never opened, so `/api/health` read `runs: 0, in_flight: 0, last_ok: null`
    for the life of a server that had just rebuilt the whole database, and the
    outcome reached the log as an unfielded `Error:` line an operator filtering
    on `event=regen` — the pivot from the regen counters — could not match.
    """

    @pytest.fixture(autouse=True)
    def _reset(self) -> None:
        metrics.REGEN.reset()

    def test_a_successful_startup_run_counts_and_carries_the_lifecycle_fields(
        self, monkeypatch: Any, caplog: pytest.LogCaptureFixture
    ) -> None:
        """The success arm: a run in the counters, and an `ok` line with the
        outcome and the duration as fields an aggregator can index."""
        caplog.set_level(logging.INFO, logger="recoverage")
        monkeypatch.setattr(cli, "_run_regen", lambda root: None)

        cli._serve_regen(Path("/tmp/project"))

        snap = metrics.REGEN.snapshot()
        assert snap["runs"] == 1
        assert snap["failures"] == 0
        # The gauge, not a lifetime counter: a run that left `in_flight` at 1
        # would report a rebuild in flight for the whole life of the process.
        assert snap["in_flight"] == 0
        assert snap["last_ok"] is True

        ok = [r for r in caplog.records if getattr(r, "log_fields", {}).get("outcome") == "ok"]
        assert len(ok) == 1
        assert ok[0].log_fields["event"] == "regen"
        assert "duration_s" in ok[0].log_fields

    def test_a_failed_startup_run_counts_a_failure_and_closes_the_gauge(
        self, monkeypatch: Any, caplog: pytest.LogCaptureFixture
    ) -> None:
        """The failure arm. The exit code is `_run_regen`'s and unchanged; what
        this adds is that the run is visible in the counters and the log, where
        a failed startup rebuild used to leave the process looking like one that
        had never run one."""
        caplog.set_level(logging.INFO, logger="recoverage")
        monkeypatch.setattr(cli, "_run_regen", _raise_exit_2)

        with pytest.raises(typer.Exit):
            cli._serve_regen(Path("/tmp/project"))

        snap = metrics.REGEN.snapshot()
        assert snap["runs"] == 1
        assert snap["failures"] == 1
        assert snap["in_flight"] == 0
        assert snap["last_ok"] is False

        failed = [
            r for r in caplog.records if getattr(r, "log_fields", {}).get("outcome") == "failed"
        ]
        assert len(failed) == 1
        assert failed[0].levelno == logging.ERROR
        assert failed[0].log_fields["event"] == "regen"

    @pytest.mark.parametrize(
        "broken",
        [float("nan"), float("inf"), 10**400, -1.0, 1e308],
    )
    def test_a_broken_clock_read_closes_the_gauge_on_every_arm(
        self, monkeypatch: Any, broken: object
    ) -> None:
        """A patched-clock elapsed past float range closes ``in_flight``.

        ``elapsed * 1000.0`` raised ``OverflowError`` on ``10**400`` before
        ``REGEN.finish`` ran, stranding the gauge at 1 for the life of the
        process; the ``%.1f`` quote raised on the same read.  The endpoint
        arm already refused both through ``api._regen_elapsed_ms`` /
        ``_regen_elapsed_s`` — this pins the startup wrapper to the same
        verdict on all three arms (ok, typer exit, base exception): the
        gauge closes, ``last_duration_ms`` reads ``None`` (never a measured
        0), and the original exit/interrupt still propagates."""
        reads = {"n": 0}

        def broken_clock() -> object:
            reads["n"] += 1
            # A float start beside an oversize int second read overflows the
            # subtraction itself (``10**400 - 0.0``), before any elapsed guard
            # can refuse it; an int start would subtract exactly to an int.
            return 0.0 if reads["n"] == 1 else broken

        for run, expected_exc, expected_ok in (
            (lambda root: None, None, True),
            (_raise_exit_2, typer.Exit, False),
            (_raise_keyboard_interrupt, KeyboardInterrupt, False),
        ):
            metrics.REGEN.reset()
            reads["n"] = 0
            monkeypatch.setattr(cli.clock, "monotonic", broken_clock)
            monkeypatch.setattr(cli, "_run_regen", run)
            if expected_exc is None:
                cli._serve_regen(Path("/tmp/project"))
            else:
                with pytest.raises(expected_exc):
                    cli._serve_regen(Path("/tmp/project"))
            snap = metrics.REGEN.snapshot()
            assert snap["in_flight"] == 0, (broken, snap)
            assert snap["last_ok"] is expected_ok, (broken, snap)
            assert snap["last_duration_ms"] is None, (broken, snap)

    def test_the_startup_and_endpoint_runs_write_one_field_shape(self) -> None:
        """The point of sharing `metrics.regen_log_fields`: one filter over
        `event=regen` has to find a run whichever entry point made it, or an
        operator pivoting from the regen counters finds only half of them."""
        assert metrics.regen_log_fields("ok", 1.5)["log_fields"]["outcome"] == "ok"
        assert metrics.regen_log_fields("failed")["log_fields"]["outcome"] == "failed"


class TestRegenFailures:
    def test_failing_in_process_regen_exits_cleanly(self, monkeypatch: Any) -> None:
        """A rebrew failure inside run_regen must get the clean exit-1 contract
        (not a raw traceback), matching the API regen endpoint's JSON 500."""
        import recoverage.regen as regen

        def boom(root: Path) -> None:
            raise RuntimeError("catastrophic catalog failure")

        monkeypatch.setattr(regen, "run_regen", boom)

        result = runner.invoke(app, ["regen"])
        assert result.exit_code == 1
        assert "catastrophic catalog failure" in result.output
        assert "Traceback" not in result.output

    def test_a_json_regen_failure_is_the_only_stderr_line(self, monkeypatch: Any) -> None:
        """``regen --json`` promises one JSON object on stderr.

        The ``Regen failed: ...`` log line used to precede the envelope in
        JSON mode, so the help's "Errors on stderr are a single JSON
        object" was false for every failure arm: the envelope carried the
        message and the log line repeated it with only the class name.
        """
        import recoverage.regen as regen

        def boom(root: Path) -> None:
            raise RuntimeError("catastrophic catalog failure")

        monkeypatch.setattr(regen, "run_regen", boom)

        result = runner.invoke(app, ["regen", "--json"])
        assert result.exit_code == 1, result.output
        assert result.stdout == ""
        lines = [line for line in result.stderr.splitlines() if line.strip()]
        assert len(lines) == 1, result.stderr
        assert _error_body(result)["kind"] == "failure"

    def test_missing_rebrew_import_error_exits_cleanly(self, monkeypatch: Any) -> None:
        """rebrew is a required dependency, so an ImportError means a broken
        install: it gets the generic exit-1 contract, with no install hint."""
        import recoverage.regen as regen

        def boom(root: Path) -> None:
            raise ImportError("No module named 'rebrew'")

        monkeypatch.setattr(regen, "run_regen", boom)

        result = runner.invoke(app, ["regen"])
        assert result.exit_code == 1
        assert "No module named 'rebrew'" in result.output
        assert "recoverage[regen]" not in result.output
        assert "Traceback" not in result.output

    def test_rebrew_error_exit_is_not_a_traceback(self, monkeypatch: Any) -> None:
        """rebrew's error_exit becomes RegenError, whose exit status the CLI
        reports as exit 1 rather than a traceback."""
        import recoverage.regen as regen

        def boom(root: Path) -> None:
            raise regen.RegenError("refresh failed", exit_code=2)

        monkeypatch.setattr(regen, "run_regen", boom)

        result = runner.invoke(app, ["regen"])
        assert result.exit_code == 2
        assert "Traceback" not in result.output

    def test_a_project_config_rebrew_cannot_read_is_a_misconfiguration(
        self, monkeypatch: Any
    ) -> None:
        """A missing or malformed rebrew-project.toml is exit 2, not a regen failure.

        rebrew's ``load_config`` runs before any of its own work, so nothing was
        rebuilt and the operator has to change something first: the same code
        ``coverage_source_or_exit`` gives the read commands for this exact file.  The
        generic arm used to report it as "rebrew regen failed: ConfigError: ..."
        and exit 1, which both named an internal class and filed a
        misconfiguration as a pipeline failure.
        """
        from rebrew.config import ConfigError as RebrewConfigError

        import recoverage.regen as regen

        def boom(root: Path) -> None:
            raise RebrewConfigError(f"{root / 'rebrew-project.toml'} is not valid TOML")

        monkeypatch.setattr(regen, "run_regen", boom)

        result = runner.invoke(app, ["regen"])
        assert result.exit_code == 2, result.output
        assert "is not valid TOML" in result.output
        assert "ConfigError" not in result.output
        assert "Traceback" not in result.output


class TestBrokenPipe:
    def test_main_reports_a_broken_pipe_as_an_envelope_in_json_mode(
        self, monkeypatch: Any, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """In JSON mode the truncation is the last stderr line as an object.

        The prose line is text mode's report; beside a JSON request it is
        the stray line the envelope contract forbids.
        """
        import recoverage.cli as cli

        class _NoFd(io.StringIO):
            def fileno(self) -> int:
                raise io.UnsupportedOperation("no fd")

        def boom() -> None:
            raise BrokenPipeError(32, "Broken pipe")

        monkeypatch.setattr(cli, "app", boom)
        monkeypatch.setattr(sys, "stdout", _NoFd())
        monkeypatch.setattr(sys, "argv", ["recoverage", "-o", "json", "stats"])
        with pytest.raises(SystemExit) as excinfo:
            cli.main()
        assert excinfo.value.code == 1
        err = capsys.readouterr().err
        lines = [line for line in err.splitlines() if line.strip()]
        body = json.loads(lines[-1])
        assert body["error"]["kind"] == "failure"
        assert "broken pipe" in body["error"]["message"]

    def test_main_converts_broken_pipe_to_clean_exit(self, monkeypatch: Any) -> None:
        """`recoverage export | head` closing stdout early must exit
        non-zero without a spurious traceback at interpreter shutdown."""
        import recoverage.cli as cli

        class _NoFd(io.StringIO):
            """Captured stdout has no real fd; the devnull redirect is skipped."""

            def fileno(self) -> int:
                raise io.UnsupportedOperation("no fd")

        def boom() -> None:
            raise BrokenPipeError(32, "Broken pipe")

        monkeypatch.setattr(cli, "app", boom)
        monkeypatch.setattr(sys, "stdout", _NoFd())
        with pytest.raises(SystemExit) as excinfo:
            cli.main()
        assert excinfo.value.code == 1

    def test_main_reruns_app_normally_after_other_errors(self, monkeypatch: Any) -> None:
        """Only BrokenPipeError is converted; other exceptions propagate."""
        import recoverage.cli as cli

        def boom() -> None:
            raise RuntimeError("unrelated crash")

        monkeypatch.setattr(cli, "app", boom)
        with pytest.raises(RuntimeError):
            cli.main()

    def test_main_exits_cleanly_when_devnull_cannot_be_opened(self, monkeypatch: Any) -> None:
        """The devnull redirect is best-effort; failing it must not raise.

        The redirect only exists to keep the interpreter's final flush quiet,
        so a host that cannot open /dev/null (a sandbox, a stripped
        container) is no reason to lose the exit status: the OSError escaped
        the handler and replaced "pipe closed" with a traceback, which is the
        one report the operator did not ask for.
        """
        import recoverage.cli as cli

        def boom() -> None:
            raise BrokenPipeError(32, "Broken pipe")

        def no_devnull(path: Any, flags: int, *args: Any) -> int:
            raise OSError(2, "No such file or directory")

        monkeypatch.setattr(cli, "app", boom)
        monkeypatch.setattr(cli.os, "open", no_devnull)
        with pytest.raises(SystemExit) as excinfo:
            cli.main()
        assert excinfo.value.code == 1

    def test_main_reports_a_runner_swallowed_broken_pipe(
        self, monkeypatch: Any, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """A real ``app()`` never raises the pipe error out: typer's
        standalone runner converts it to ``SystemExit(1)`` under its
        flush-pacifying ``sys.stdout``, so the direct arm never saw the
        console case and ``recoverage schema | head`` exited 1 in silence.
        ``main`` reads the wrapper swap back and reports the truncation
        on stderr, exit 1."""
        from typer._click.utils import PacifyFlushWrapper

        import recoverage.cli as cli

        def boom() -> None:
            sys.stdout = PacifyFlushWrapper(io.StringIO())
            raise SystemExit(1)

        monkeypatch.setattr(cli, "app", boom)
        monkeypatch.setattr(sys, "argv", ["recoverage", "schema"])
        with pytest.raises(SystemExit) as excinfo:
            cli.main()
        assert excinfo.value.code == 1
        captured = capsys.readouterr()
        assert "output pipe closed (broken pipe)" in captured.err
        assert captured.out == ""

    def test_main_does_not_report_a_plain_exit_1_as_a_broken_pipe(
        self, monkeypatch: Any, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """A command's own exit 1 (no pipe was closed) keeps its silence:
        the flush of the untouched stdout succeeds, so no truncation line
        is added beside the command's own report."""
        import recoverage.cli as cli

        def boom() -> None:
            raise SystemExit(1)

        monkeypatch.setattr(cli, "app", boom)
        monkeypatch.setattr(sys, "argv", ["recoverage", "stats"])
        with pytest.raises(SystemExit) as excinfo:
            cli.main()
        assert excinfo.value.code == 1
        captured = capsys.readouterr()
        assert "output pipe closed" not in captured.err


def test_export_md_rows_match_the_header() -> None:
    """Every markdown row must have as many cells as the header.

    The row builder emitted near_match twice against an 8-column header, so
    Stub rendered under the Coverage heading and the real coverage landed in an
    unlabeled 9th column — every markdown export read as a malformed table.
    """
    result = runner.invoke(app, ["export", "--format", "md"])
    assert result.exit_code == 0
    lines = [ln for ln in result.output.splitlines() if ln.strip()]
    header = next(ln for ln in lines if ln.startswith("| Section |"))
    ncols = header.count("|") - 1
    for line in lines:
        if not line.startswith("| ") or set(line) <= set("|- "):
            continue
        assert line.count("|") - 1 == ncols, f"row does not match header: {line}"


def test_export_help_names_the_line_ending_the_csv_writes() -> None:
    """The CSV arm writes a fixed LF (`reporting.csv_text`), not the platform's ending.

    Typer forces a terminal under GITHUB_ACTIONS or FORCE_COLOR, so the help is
    read through Rich's plain text: the escapes otherwise split the sentence."""
    result = runner.invoke(app, ["export", "--help"], env={"COLUMNS": "200"})
    assert result.exit_code == 0
    text = " ".join(Text.from_ansi(result.output).plain.split())
    assert "platform's line ending" not in text
    assert "rows end in a line feed on every platform" in text


def test_export_md_escapes_a_backslash_before_a_pipe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    r"""A name holding `\|` stays one cell: GFM reads `\\|` as a backslash and a cell break."""
    directory = _coverage_dir(tmp_path)
    _write_sections(directory, ["a\\|b"], [("a\\|b", 0, 16, "exact")])
    monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))
    result = runner.invoke(app, ["export", "--format", "md"])
    assert result.exit_code == 0
    row = next(ln for ln in result.output.splitlines() if ln.startswith("| a"))
    assert row.startswith("| a\\\\\\|b | ")


# ── stdout encoding ───────────────────────────────────────────────


def _unicode_dir(tmp_path: Path) -> Path:
    """A coverage directory whose target id and section name are both non-ASCII."""
    directory = _coverage_dir(tmp_path)
    write_coverage(
        directory,
        "café & bar",
        {".données": {"size": 100, "unitBytes": 16, "columns": 8, "cells": [cell(0, 50, "exact")]}},
    )
    return directory


@pytest.mark.skipif(not HAS_DB, reason="no coverage documents")
class TestExportStdoutEncoding:
    """The export must not inherit the locale's codec.

    Target ids and section names come from the PE image, so a non-ASCII one
    is ordinary input.  With stdout on an ASCII codec the CSV writer raised
    UnicodeEncodeError part-way through, leaving a truncated file behind the
    `> coverage.csv` redirect the help text documents.
    """

    def _ascii_stdout(self, monkeypatch: pytest.MonkeyPatch) -> io.BytesIO:
        buffer = io.BytesIO()
        monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(buffer, encoding="ascii"))
        return buffer

    def test_csv_export_survives_an_ascii_stdout(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        directory = _unicode_dir(tmp_path)
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))
        buffer = self._ascii_stdout(monkeypatch)
        # Called directly, not through CliRunner: the runner swaps in its own
        # UTF-8 stdout, which is exactly the codec under test.
        cli.export(output_format=cli.ExportFormat.csv, json_flag=False, target=None)
        sys.stdout.flush()
        assert ".données" in buffer.getvalue().decode("utf-8")

    def test_md_export_survives_an_ascii_stdout(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        directory = _unicode_dir(tmp_path)
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))
        buffer = self._ascii_stdout(monkeypatch)
        cli.export(output_format=cli.ExportFormat.md, json_flag=False, target=None)
        sys.stdout.flush()
        text = buffer.getvalue().decode("utf-8")
        assert "## café & bar" in text
        assert ".données" in text


class TestStdoutWritesAPathTheFilesystemSpelledInBytes:
    """A coverage directory whose NAME is not UTF-8 must still be printable.

    ``os.environ`` is decoded with ``surrogateescape`` like every filename, so
    ``RECOVERAGE_SNAPSHOTS=/mnt/db\\xff`` (a volume mounted, or an archive extracted,
    with a byte outside UTF-8 in the name) reaches the CLI holding U+DCFF.  The
    banner, the db warning and the config check all print that path, and a
    stdout pinned to UTF-8 with ``strict`` refused it: ``recoverage config``
    died on a UnicodeEncodeError before printing anything at all.  With the
    codec pinned, a lone surrogate is the only text UTF-8 cannot encode, so
    ``replace`` is the handler the other operator-facing streams here already
    use.
    """

    @staticmethod
    def coverage_source_with_a_foreign_byte(tmp_path: Path) -> Path:
        directory = path_the_filesystem_holds(tmp_path, b"db\xff")
        if directory is None:
            pytest.skip("the filesystem cannot name a directory with a byte outside UTF-8")
        directory.mkdir()
        return directory

    def test_config_reports_a_directory_named_in_bytes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from typer.testing import CliRunner

        from recoverage.cli import app

        directory = self.coverage_source_with_a_foreign_byte(tmp_path)
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))
        result = CliRunner().invoke(app, ["config"])
        assert result.exit_code == 0, result.output
        assert "no coverage-*.toml" in result.output

    def test_a_utf8_stdout_is_pinned_off_strict(self) -> None:
        """The already-UTF-8 case is the common one, and it was the unfixed one.

        ``_utf8_stream`` built its ``errors="replace"`` wrapper only for a
        stream that was NOT already UTF-8, so on a modern locale, where stdout
        is UTF-8 from the start, the handler its own docstring promises was
        never installed and the stream kept the strict one it was opened with.
        """
        from recoverage.cli import _utf8_stream

        sink = io.BytesIO()
        stdout = io.TextIOWrapper(sink, encoding="utf-8", errors="strict")
        pinned = _utf8_stream(stdout)
        assert pinned is stdout
        assert pinned.errors == "replace"
        pinned.write("db\udcff\n")
        pinned.flush()
        assert sink.getvalue().decode("utf-8").startswith("db")


def test_the_banner_names_each_address_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """On a loopback bind the dashboard URL and the listener are one address.

    The banner printed it twice ("Serving coverage dashboard at X", then
    "Listening on: X"), and labelled the coverage directory "DB", a SQLite
    word for what are now TOML documents.
    """

    class _StubApp:
        @staticmethod
        def run(**kwargs: Any) -> None:
            _listen_once(**kwargs)
            raise KeyboardInterrupt

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("recoverage.webapp.app", _StubApp)
    monkeypatch.setattr(cli, "open_browser", lambda _url: None)
    monkeypatch.setattr(sys, "argv", ["recoverage", "serve", "--port", "0", "--no-open"])
    with pytest.raises(SystemExit):
        cli.main()
    out = capsys.readouterr().out
    assert out.count("http://127.0.0.1:") == 1
    assert "Listening on" not in out
    assert "  Coverage: " in out
    assert "  DB: " not in out


def test_a_port_another_process_holds_prints_no_banner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The banner waits for the bind.

    It used to print "Serving coverage dashboard at ..." and the whole config
    block before the listener bound, so a port conflict read as a dashboard
    that started and then "Failed to start" under it.
    """
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("recoverage.api._ensure_db_watcher", lambda: None)
    with socket.socket() as holder:
        holder.bind(("127.0.0.1", 0))
        holder.listen()
        port = holder.getsockname()[1]
        monkeypatch.setattr(sys, "argv", ["recoverage", "serve", "--port", str(port), "--no-open"])
        with pytest.raises(SystemExit) as exc:
            cli.main()
    assert exc.value.code == 1
    captured = capsys.readouterr()
    assert "Serving coverage dashboard" not in captured.out
    assert "  Config: " not in captured.out
    assert f"Failed to start server on http://127.0.0.1:{port}" in captured.err


class TestOpenWarnsWithoutAListener:
    """`open` says when the address it opens has no dashboard behind it.

    A mistyped port, or a dashboard that is not running, opened a tab that
    could only fail and exited 0 with "Opening ..." as the whole report.
    """

    def test_a_closed_port_is_named(self, monkeypatch: Any) -> None:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        opened: list[str] = []
        monkeypatch.setattr("recoverage.cli.open_browser", lambda url: opened.append(url) or True)
        # The deferred probe must not burn its whole listen window here:
        # shorten it so the warning arm syncs and returns.
        monkeypatch.setattr("recoverage.cli._OPEN_LISTEN_WAIT_SECONDS", 0.05)
        result = runner.invoke(app, ["open", "--port", str(port)])
        assert result.exit_code == 0
        # Nothing is listening, so no tab is handed to the browser now;
        # the deferred opener holds it until a listener answers (or its
        # window lapses), which is the `serve` opener's own contract.
        assert opened == []
        assert f"nothing is listening at http://127.0.0.1:{port}" in result.stderr
        assert "recoverage serve" in result.stderr

    def test_a_closed_port_opens_once_the_listener_answers(self, monkeypatch: Any) -> None:
        """A retry of `open` before the server binds still opens its tab.

        The warning arm defers through `_open_when_listening`'s probe
        rather than launching into a refused connection: once the
        dashboard binds, the held tab lands instead of the reader
        retyping the URL from the banner. Driven through the deferral
        directly, not through `CliRunner` in a thread: the runner owns
        the process streams for the duration of the invoke, and a
        late-binding thread would write to them after they close.
        """
        import threading

        from recoverage import cli

        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        opened: list[str] = []
        monkeypatch.setattr("recoverage.cli.open_browser", lambda url: opened.append(url) or True)
        monkeypatch.setattr("recoverage.cli._OPEN_LISTEN_WAIT_SECONDS", 2.0)
        server = socket.socket()
        thread = threading.Thread(
            target=cli._open_when_listening, args=(f"http://127.0.0.1:{port}",)
        )
        thread.start()
        server.bind(("127.0.0.1", port))
        server.listen(1)
        thread.join(timeout=5)
        assert not thread.is_alive(), "the deferred opener never released the tab"
        server.close()
        assert opened == [f"http://127.0.0.1:{port}"]

    def test_a_listening_port_opens_quietly(self, monkeypatch: Any) -> None:
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            port = listener.getsockname()[1]
            monkeypatch.setattr("recoverage.cli.open_browser", lambda _url: True)
            result = runner.invoke(app, ["open", "--port", str(port)])
        assert result.exit_code == 0
        assert "nothing is listening" not in result.stderr

    def test_running_open_twice_opens_one_tab(self, monkeypatch: Any) -> None:
        """A second `open` for the same URL launches nothing a second time.

        `open` is the retry-shaped surface: a script or entrypoint that
        loses the first answer re-runs the command, and the browser
        launch is the side effect the repeat must not duplicate. The
        claim is per URL inside its retention window, so the second run
        converges to the one-run state; a fresh URL still opens, and a
        failed launch releases its claim so its retry retries for real.
        """
        from recoverage import cli

        opened: list[str] = []
        monkeypatch.setattr("recoverage.cli.open_browser", lambda url: opened.append(url) or True)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            port = listener.getsockname()[1]
            first = runner.invoke(app, ["open", "--port", str(port)])
            second = runner.invoke(app, ["open", "--port", str(port)])
        assert first.exit_code == 0, first.output
        assert second.exit_code == 0, second.output
        assert opened == [f"http://127.0.0.1:{port}"], opened
        # A different URL is a different operation and still opens.
        other_url = "http://127.0.0.1:9/unrelated"
        assert cli._claim_opened_url(other_url) is True
        assert cli._claim_opened_url(other_url) is False
        # A failed launch releases its claim: the retry relaunches.
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            failed_port = listener.getsockname()[1]
            monkeypatch.setattr("recoverage.cli.open_browser", lambda _url: False)
            failed = runner.invoke(app, ["open", "--port", str(failed_port)])
            assert failed.exit_code == 1, failed.output
            relaunched: list[str] = []
            monkeypatch.setattr(
                "recoverage.cli.open_browser", lambda url: relaunched.append(url) or True
            )
            retry = runner.invoke(app, ["open", "--port", str(failed_port)])
            assert retry.exit_code == 0, retry.output
            assert relaunched == [f"http://127.0.0.1:{failed_port}"]
        # The ledger is bounded: an entry past its window claims again.
        # Past, not at: stamp + TTL can round below stamp + TTL in float
        # (599.9999999999982 observed), leaving the entry unexpired.
        # The on-disk claim is beside it: expire it too, or the window's
        # expiry above would still read as a live claim from any process.
        claim_path = cli._opened_url_claim_path(f"http://127.0.0.1:{port}")
        assert claim_path is not None and claim_path.exists()
        claim_path.unlink()
        monkeypatch.setattr(
            "recoverage.cli.clock.monotonic",
            lambda: (
                cli._OPENED_URLS[f"http://127.0.0.1:{port}"] + cli._OPENED_URL_TTL_SECONDS + 1.0
            ),
        )
        assert cli._claim_opened_url(f"http://127.0.0.1:{port}") is True

    def test_a_second_process_open_converges_to_one_tab(
        self, monkeypatch: Any, tmp_path: Path
    ) -> None:
        """A retried `open` is a new process: the on-disk claim dedupes it.

        The in-process ledger alone cannot see a second process, so two
        processes each launched a tab for one URL (the duplicate the
        `idempotent` claim forbids).  The claim file under the cache dir
        is the cross-process half: process B finds process A's live
        claim and launches nothing, process A's failed launch releases
        the file so its retry relaunches, and a claim past its window
        (mtime aged out) claims again.
        """
        import time

        from recoverage import cli

        monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
        url = "http://127.0.0.1:9/cross-process"
        assert cli._disk_opened_url_claimed(url) is False
        assert cli._claim_opened_url(url) is True
        assert cli._disk_opened_url_claimed(url) is True
        # A second process has an empty `_OPENED_URLS`; the file alone
        # must refuse its claim.
        with cli._OPENED_URLS_LOCK:
            cli._OPENED_URLS.clear()
        assert cli._claim_opened_url(url) is False
        # A failed launch releases both tiers: the retry relaunches.
        cli._release_opened_url(url)
        assert cli._disk_opened_url_claimed(url) is False
        assert cli._claim_opened_url(url) is True
        # A claim past its retention window expires and claims again.
        claim_path = cli._opened_url_claim_path(url)
        assert claim_path is not None
        stale = time.time() - cli._OPENED_URL_TTL_SECONDS - 1.0
        claim_path.touch()
        import os

        os.utime(claim_path, (stale, stale))
        assert cli._disk_opened_url_claimed(url) is False
        with cli._OPENED_URLS_LOCK:
            cli._OPENED_URLS.clear()
        assert cli._claim_opened_url(url) is True


def test_retry_after_collapses_a_broken_clock_reading_to_the_floor() -> None:
    """A finite-but-huge remainder is the broken-clock class.

    ``ceil(1e308)`` is a 309-digit Retry-After naming a wait no client
    can act on; the cooldown arm's own ``wait`` took that spelling
    directly beside the guarded detail figure.
    """
    from recoverage import api

    assert api._retry_after_seconds(1e308) == 1
    assert api._retry_after_seconds(float("inf")) == 1
    assert api._retry_after_seconds(float("nan")) == 1
    assert api._retry_after_seconds(2.5) == 3


def test_a_non_finite_clock_read_cannot_pin_the_auth_throttle_or_its_retry_after() -> None:
    """NaN stamps prune; a ``-inf`` read ceils to the window, never raises.

    Ten failures reserved under a NaN clock read once read as live at
    every later real time (``now - nan >= window`` is False forever,
    the peer throttled with a 1s Retry-After that never freed a slot),
    and a finite window read at ``now=-inf`` made the remainder
    ``+inf`` so the 429's own ``math.ceil`` raised OverflowError beside
    the refusal it was spelling.
    """
    import math

    peer = "203.0.113.99-nan-clock"
    try:
        for _ in range(server._AUTH_FAIL_MAX):
            assert not server._auth_throttle(peer, float("nan"), reserve_slot=True)
        # The NaN window is spent at the next finite read, not pinned.
        assert not server._auth_throttle(peer, 1e9, reserve_slot=True)
        server._auth_failures.pop(peer, None)
        for _ in range(server._AUTH_FAIL_MAX):
            assert not server._auth_throttle(peer, 100.0, reserve_slot=True)
        assert server._auth_throttle(peer, 100.0, reserve_slot=False)
        assert math.ceil(server._auth_throttle_retry_after(peer, float("-inf"))) == int(
            server._AUTH_FAIL_WINDOW_SECONDS
        )
        assert math.ceil(server._auth_throttle_retry_after(peer, -1e308)) == int(
            server._AUTH_FAIL_WINDOW_SECONDS
        )
        # The honest remainder is untouched: half the window elapsed.
        assert server._auth_throttle_retry_after(peer, 130.0) == 30.0
    finally:
        server._auth_failures.pop(peer, None)


def test_a_non_finite_stamp_prunes_from_the_regen_ledgers_and_claims() -> None:
    """A NaN ledger stamp must not replay/block for the life of the process."""
    import threading

    from recoverage import api

    ledger: dict[str, float] = {"nan-key": float("nan"), "fresh": 1e9}
    api._prune_expired(ledger, 1e9)
    assert ledger == {"fresh": 1e9}
    claims_key = ("target", "section")
    api._DATA_CACHE_BUILDING[claims_key] = (threading.Event(), float("nan"))  # type: ignore[assignment]
    try:
        api._prune_stale_claims(1e9)
        assert claims_key not in api._DATA_CACHE_BUILDING
    finally:
        api._DATA_CACHE_BUILDING.pop(claims_key, None)  # type: ignore[arg-type]


@pytest.mark.parametrize("force_color", [False, True])
def test_the_root_help_examples_line_up_inside_80_columns(
    monkeypatch: pytest.MonkeyPatch, force_color: bool
) -> None:
    """The examples are one block, each comment in one column, and no line is
    wider than the terminal a reader opens. One paragraph per example spread
    nine lines over eighteen, with every comment at a different column."""
    if force_color:
        monkeypatch.setenv("FORCE_COLOR", "1")
    else:
        monkeypatch.delenv("FORCE_COLOR", raising=False)
    result = CliRunner().invoke(app, ["--help"], terminal_width=80)
    assert result.exit_code == 0
    lines = Text.from_ansi(result.output).plain.splitlines()
    start = lines.index(next(line for line in lines if line.strip() == "Examples:"))
    block = [line for line in lines[start + 2 :] if line.strip()][: len(cli._HELP_EXAMPLES)]
    assert len(block) == len(cli._HELP_EXAMPLES), block
    assert all(line.lstrip().startswith("recoverage") for line in block), block
    assert len({line.index("#") for line in block}) == 1, block
    assert all(len(line.rstrip()) <= 80 for line in lines), "a help line overflows 80 columns"


def test_an_untimed_request_is_filed_as_an_invalid_duration() -> None:
    """A finish with no start stamp counts, but decides no latency.

    ``before_request`` never ran on this thread, so the duration is
    inconclusive: the request still lands in total (with its status
    class) and in invalid_durations, so a run of only untimed requests
    cannot read as total 0 / error_rate None -- a clean pass over work
    nobody measured. No latency window gains a sample.
    """
    from recoverage import metrics as _metrics
    from recoverage import server as _srv

    _metrics.REQUESTS.reset()
    try:
        _srv._finish_request()
        snap = _metrics.REQUESTS.snapshot()
    finally:
        _metrics.REQUESTS.reset()
    assert snap["total"] == 1, snap
    assert snap["invalid_durations"] == 1, snap
    assert snap["error_rate"] == 0.0, snap
    assert snap["p95_ms"] is None and snap["latency_window"] == 0, snap
    assert snap["slow"] == 0, snap


def test_a_regen_clock_past_float_range_closes_the_gauge(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``10**400`` seconds is inconclusive, not an exception out of the tail.

    ``elapsed * 1000.0`` raised OverflowError before ``finish`` could
    close ``in_flight``, stranding the gauge at 1 and replacing the JSON
    verdict; the counter now reads ``last_duration_ms: None`` beside
    ``last_ok`` True, exactly as a nan read does.
    """
    import json
    from pathlib import Path

    import recoverage.api as _api
    from recoverage import metrics as _metrics

    def broken_after_start() -> object:
        broken_after_start.reads += 1  # type: ignore[attr-defined]
        total = broken_after_start.reads  # type: ignore[attr-defined]
        return 0 if total == 1 else 10**400

    broken_after_start.reads = 0  # type: ignore[attr-defined]
    monkeypatch.setattr(_api.clock, "monotonic", broken_after_start)
    monkeypatch.setattr(_api, "run_regen", lambda root: None)
    monkeypatch.setattr(_api, "_project_dir", lambda: Path("/nonexistent"))
    response = _api._do_regen("127.0.0.1")
    assert json.loads(response) == {"ok": True}, response
    regen = _metrics.REGEN.snapshot()
    assert regen["in_flight"] == 0, regen
    assert regen["last_ok"] is True, regen
    assert regen["last_duration_ms"] is None, regen


def test_a_broken_clock_decides_the_sse_waits_instead_of_hanging() -> None:
    """NaN/inf/oversize reads expire both SSE waits, never raise or park.

    ``deadline - monotonic()`` on a refused read is NaN (every
    ``remaining <= 0`` False) or raises: the frame wait passed it to
    ``queue.get(timeout=)`` -- ``ValueError`` out of the generator --
    and the watcher wait spun on ``wait(nan)`` forever, answering
    neither a poll nor a stop. The same collapse ``clock.wait_event``
    gives a bad deadline: expired.
    """
    import queue as _queue
    import threading as _threading

    import recoverage.api as _api
    from recoverage import clock as _clock

    orig = _clock.monotonic
    for broken in (float("nan"), float("inf"), 10**400, "x"):
        _clock.monotonic = lambda v=broken: v  # type: ignore[assignment]
        try:
            stream = _api._SSEStream.__new__(_api._SSEStream)
            stream._stop = _threading.Event()
            stream._queue = _queue.Queue()
            assert stream._await_frame() is None, broken
            client_q: _queue.Queue[bytes] = _queue.Queue()
            _api._SSE_CLIENTS[client_q] = "127.0.0.1"
            try:
                assert _api._db_watcher_wait(_threading.Event()) is True, broken
            finally:
                _api._SSE_CLIENTS.pop(client_q, None)
        finally:
            _clock.monotonic = orig


@pytest.mark.skipif(os.name == "nt", reason="Windows refuses to replace a DLL a reader holds open")
def test_a_straddling_dll_load_cannot_regress_the_memo(tmp_path) -> None:
    """A load whose read straddled a rebuild-by-rename files nothing.

    The stale loader resolves against the old inode, the fresher one
    files the new bytes, and the stale install must not overwrite them:
    installed over the winner it regresses every later reader, and
    stamp-less (a stat blip on the stale thread) it could never be
    invalidated again.  Both arms converge on the next replace.
    """
    import threading as _threading

    from recoverage import server as srv

    key = "__straddle_race_target__"
    path = tmp_path / "game.dll"
    real_find = srv.find_dll_path
    real_stamp = srv._binary_stamp_at
    real_open = Path.open
    entered, release = _threading.Event(), _threading.Event()
    gate = {"used": False}

    class GatedReader:
        def __init__(self, fh) -> None:
            self._fh = fh
            self._done = False

        def read(self, n=-1):
            if not self._done:
                self._done = True
                entered.set()
                assert release.wait(timeout=10)
            return self._fh.read(n)

        def __enter__(self) -> GatedReader:
            return self

        def __exit__(self, *args) -> bool | None:
            return self._fh.__exit__(*args)

    def gated_open(self, *args, **kwargs):
        fh = real_open(self, *args, **kwargs)
        if self == path and not gate["used"] and _threading.current_thread().name == "stale-loader":
            gate["used"] = True
            return GatedReader(fh)
        return fh

    def drop_stamp_once(p):
        stamp = real_stamp(p)
        if _threading.current_thread().name == "stale-loader":
            return None  # the transient-stat-failure arm of _binary_stamp_at
        return stamp

    outcome: dict[str, bytes | None] = {}

    def stale_load() -> None:
        outcome["stale"] = srv.load_dll(key)

    def run() -> bytes:
        srv.clear_target_cache()
        path.write_bytes(b"MZ-old-bytes")
        entered.clear()
        release.clear()
        gate["used"] = False
        thread = _threading.Thread(target=stale_load, name="stale-loader", daemon=True)
        thread.start()
        try:
            assert entered.wait(timeout=10)
            fresh = tmp_path / "game.dll.new"
            fresh.write_bytes(b"MZ-new-bytes")
            fresh.replace(path)
            assert srv.load_dll(key) == b"MZ-new-bytes"
            release.set()
            thread.join(timeout=10)
            assert not thread.is_alive()
            assert outcome["stale"] == b"MZ-old-bytes"  # handed back uncached
        finally:
            release.set()
            thread.join(timeout=5)
        third = tmp_path / "game.dll.new2"
        third.write_bytes(b"MZ-third-bytes")
        third.replace(path)
        return srv.load_dll(key) or b""

    srv.find_dll_path = lambda target: path  # type: ignore[assignment]
    try:
        for stamp_arm in (real_stamp, drop_stamp_once):
            srv._binary_stamp_at = stamp_arm  # type: ignore[assignment]
            Path.open = gated_open  # type: ignore[assignment]
            try:
                assert run() == b"MZ-third-bytes", stamp_arm
            finally:
                Path.open = real_open  # type: ignore[assignment]
    finally:
        srv._binary_stamp_at = real_stamp  # type: ignore[assignment]
        srv.find_dll_path = real_find  # type: ignore[assignment]
        srv.clear_target_cache()


def test_a_straddling_spelling_probe_cannot_refill_the_memo(tmp_path) -> None:
    """A probe straddling the broadcast clear publishes nothing.

    The memo key names no tree version, so without the generation guard
    the stale probe's pre-rebuild answer lands in the emptied memo (or
    over the fresher entry a post-rebuild probe filed) and the source
    pane 404s a file that is on disk until the next rebuild.
    """
    import threading as _threading
    import unicodedata as _ud

    from recoverage import server as srv

    directory = tmp_path / "src"
    directory.mkdir()
    composed = _ud.normalize("NFC", "naïve.c")
    decomposed = _ud.normalize("NFD", composed)
    probe = tmp_path / "probe"
    probe.mkdir()
    (probe / decomposed).touch()
    if (probe / composed).exists():
        pytest.skip("filesystem normalizes names: both spellings open one file")
    real_exists = Path.exists
    entered, release = _threading.Event(), _threading.Event()
    gate = {"armed": True}

    def gated_exists(self):
        found = real_exists(self)
        if (
            gate["armed"]
            and _threading.current_thread().name == "stale-probe"
            and self.name == decomposed
            and self.parent == directory
        ):
            gate["armed"] = False
            entered.set()
            assert release.wait(timeout=10)
        return found

    outcome: dict[str, str] = {}

    def stale_probe() -> None:
        outcome["stale"] = srv.match_filesystem_spelling(tmp_path, "src/" + composed)

    srv.clear_target_cache()
    Path.exists = gated_exists  # type: ignore[assignment]
    thread = _threading.Thread(target=stale_probe, name="stale-probe", daemon=True)
    try:
        thread.start()
        assert entered.wait(timeout=10)
        (directory / decomposed).write_text("int x;", encoding="utf-8")
        srv.clear_target_cache()
        assert srv.match_filesystem_spelling(tmp_path, "src/" + composed) == ("src/" + decomposed)
        release.set()
        thread.join(timeout=10)
        assert not thread.is_alive()
        assert outcome["stale"] == "src/" + composed  # answered, uncached
        assert srv.match_filesystem_spelling(tmp_path, "src/" + composed) == ("src/" + decomposed)
    finally:
        Path.exists = real_exists  # type: ignore[assignment]
        release.set()
        thread.join(timeout=5)
        srv.clear_target_cache()


class TestSnapshotIndexPublicationIsFrozen:
    """A memo published by ``server._snapshot_index`` is shared by every
    concurrent caller, so it must refuse mutation rather than hand each
    thread the same bare dict to corrupt (or resize under another reader).
    """

    def test_status_and_verify_indexes_refuse_mutation(self, tmp_path: Path) -> None:
        from coverage_fixture import build_synthetic_coverage

        build_synthetic_coverage(tmp_path)
        snap = next(iter(server.load_all(tmp_path).values()))
        if snap is None:
            pytest.skip("no snapshot loader on server")
        indexes = (server.status_rows(snap), server.verify_by_va(snap), server.globals_by_va(snap))
        for index in indexes:
            with pytest.raises(TypeError):
                index["__probe__"] = None  # type: ignore[index]
