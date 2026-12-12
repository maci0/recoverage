"""Re-run safety of the tools/ serve harness.

``tools/smoke.py`` and ``tools/lint_html.py`` both build their sample coverage
through :func:`build_sample_db`, and CI runs both (the smoke job runs
``smoke.py`` and then ``smoke.py --expect-failure``).  The harness must
therefore produce the same documents however many times it is called, into the
same directory or a fresh one, without leaking process-wide state.

It must also fail LOUDLY: a server that refuses to boot writes why on its
stderr, and the harness used to send that stream to ``DEVNULL`` and report
only the exit code, so a CI log named a failure with no cause and no way to
act on it.
"""

from __future__ import annotations

import hashlib
import io
import subprocess
import sys
from pathlib import Path
from typing import Any, cast

REPO_ROOT = next(p for p in Path(__file__).resolve().parents if (p / "pyproject.toml").is_file())


class PopenWithTail(subprocess.Popen[bytes]):
    """A child whose stderr log rides on the handle, as the harness defines it."""

    stderr_tail: Path


sys.path.insert(0, str(REPO_ROOT / "tools"))
from _serve_harness import (  # noqa: E402
    SERVER_STDERR_CAPTURE_BYTES,
    _banner_port,
    _StderrPopen,
    build_sample_db,
    report_server_exit,
    server_stderr,
    wait_for,
)
from smoke import _full_probe_ok, _health_status  # noqa: E402


def _digest(db: Path) -> str:
    return hashlib.sha256(db.read_bytes()).hexdigest()


def _snapshot(db_dir: Path) -> Any:
    """The synthetic document, read through the real reader.

    *db_dir* is the directory the documents live in; the reader resolves the
    directory from the project ROOT, which is one level up.
    """
    from rebrew.coverage.toml import load_coverage_from

    return load_coverage_from(db_dir, "FAKEDLL")


def _count(directory: Path) -> int:
    """Cells the synthetic document carries."""
    return sum(len(section.cells) for section in _snapshot(directory).sections.values())


def load_functions(directory: Path) -> tuple[Any, ...]:
    """Functions the synthetic document carries."""
    return tuple(_snapshot(directory).functions)


def test_banner_reader_drains_stdout_until_server_exit() -> None:
    with subprocess.Popen(
        [
            sys.executable,
            "-c",
            (
                "import sys\n"
                'print("Serving coverage dashboard at http://127.0.0.1:1234", flush=True)\n'
                "sys.stdin.readline()\n"
                'print("x" * (256 * 1024), flush=True)\n'
            ),
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    ) as proc:
        assert proc.stdin is not None and proc.stdout is not None
        try:
            port, reap_stdout = _banner_port(proc, io.BytesIO())
            assert port == 1234
            proc.stdin.write(b"finish banner\n")
            proc.stdin.flush()
            assert proc.wait(timeout=10) == 0
            reap_stdout()
            assert proc.stdout.closed
        finally:
            if proc.poll() is None:
                proc.kill()


class TestBuildSampleDbRerun:
    def test_two_directories_one_process_build_identical_databases(self, tmp_path: Path) -> None:
        """A second call must build, not no-op on the already-imported conftest."""
        first = build_sample_db(tmp_path / "one")
        second = build_sample_db(tmp_path / "two")

        assert first.is_file(), "first call built nothing"
        assert second.is_file(), "second call into a fresh directory built nothing"
        assert _digest(first) == _digest(second)

    def test_rerun_over_an_existing_db_rebuilds_it(self, tmp_path: Path) -> None:
        """Re-running over a populated directory converges instead of failing."""
        build_sample_db(tmp_path / "proj").write_text("corrupt!", encoding="utf-8")

        rebuilt = build_sample_db(tmp_path / "proj")

        assert _digest(rebuilt) == _digest(build_sample_db(tmp_path / "other"))
        assert _count(rebuilt.parent) == 9
        assert len(load_functions(rebuilt.parent)) == 3

    def test_repeated_calls_leave_no_process_state_behind(self, tmp_path: Path) -> None:
        """sys.path and the cwd are restored, so N calls cost N entries, not 2N."""
        path_before = list(sys.path)
        cwd_before = Path.cwd()

        for i in range(3):
            build_sample_db(tmp_path / f"proj{i}").unlink()

        assert sys.path == path_before
        assert Path.cwd() == cwd_before


def _finished_proc(tmp_path: Path, stderr_bytes: bytes) -> Any:
    """A reaped child with *stderr_bytes* standing in for what it wrote."""
    log = tmp_path / "serve.log"
    log.write_bytes(stderr_bytes)
    proc = _StderrPopen([sys.executable, "-c", "pass"])
    proc.wait()
    cast(PopenWithTail, proc).stderr_tail = log
    return proc


class TestServerBootFailureIsReported:
    """The exit report has to carry the server's cause, not only its code.

    A harness that answers ``server exited early with code 1`` and nothing
    else turns every boot failure — a bound port, an unparseable
    ``rebrew-project.toml``, a coverage override pointing at a file, an
    import error in the tree under test — into a CI log line with no way to
    act on it.  The stream is a temp file the harness deletes on the way out,
    so the read has to work before the teardown, which is where the failure
    paths sit.
    """

    def test_the_stderr_reaches_the_report(self, tmp_path: Path) -> None:
        proc = _finished_proc(
            tmp_path, b"Failed to start server: Address already in use\nsecond line\n"
        )

        out = io.StringIO()
        report_server_exit(proc, out)
        report = out.getvalue()

        assert "code 0" in report
        assert "Address already in use" in report, "the cause did not reach the report"
        assert "second line" in report, "the whole tail is the report, not its first line"

    def test_a_silent_child_says_so_rather_than_pretending(self, tmp_path: Path) -> None:
        """An empty stderr is its own answer, and is labelled as one."""
        proc = _finished_proc(tmp_path, b"   \n\n")

        out = io.StringIO()
        report_server_exit(proc, out)

        assert "code 0" in out.getvalue()
        assert "server stderr was empty" in out.getvalue()

    def test_a_live_server_reports_nothing(self, tmp_path: Path) -> None:
        """The report is for the exit path; a healthy run stays silent."""
        log = tmp_path / "serve.log"
        log.write_bytes(b"Starting recoverage server\n")
        proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        cast(PopenWithTail, proc).stderr_tail = log
        try:
            out = io.StringIO()
            report_server_exit(proc, out)
            assert out.getvalue() == ""
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=10)

    def test_the_tail_is_bounded(self, tmp_path: Path) -> None:
        """A chatty server cannot grow the report without limit."""
        proc = _finished_proc(tmp_path, b"x" * (SERVER_STDERR_CAPTURE_BYTES * 2))

        tail = server_stderr(proc)

        assert len(tail) <= SERVER_STDERR_CAPTURE_BYTES
        assert tail, "a short read of an oversized log is a read, not an empty answer"

    def test_a_missing_capture_is_not_an_exception(self) -> None:
        """A process started without the harness still has a reportable exit."""
        proc = subprocess.Popen([sys.executable, "-c", "pass"])
        proc.wait()

        out = io.StringIO()
        report_server_exit(proc, out)

        assert "code 0" in out.getvalue()
        assert "server stderr was empty" in out.getvalue()


class TestSmokeHealthVerdict:
    """The smoke verdict is the parsed `status`, not a substring anywhere.

    A degraded health body that quotes "healthy" in a config value or a
    reason passed the old `b'"healthy"' in body` probe while the endpoint
    itself said degraded, so the full smoke went green on a server that
    had failed to load coverage.
    """

    def test_a_degraded_body_quoting_healthy_is_degraded(self) -> None:
        body = b'{"status": "degraded", "config": {"x": "healthy"}}'
        assert _health_status(body) == "degraded"

    def test_an_unparseable_body_decides_nothing(self) -> None:
        assert _health_status(b"not json") is None
        assert _health_status(b"") is None
        assert _health_status(b'{"status": 200}') is None
        assert _health_status(b'{"other": "healthy"}') is None

    def test_a_bare_200_with_no_body_passes_no_probe(self) -> None:
        """The full smoke's per-probe verdict needs the work, not the code.

        A 200 over an empty or garbled body passed every `/api/*` probe
        while the endpoint served nothing, so the smoke went green on a
        server that answered without working: the planted-fault arm.
        """
        assert not _full_probe_ok("/api/targets/FAKEDLL/data", 200, b"")
        assert not _full_probe_ok("/api/targets/FAKEDLL/data", 200, b"not json")
        assert not _full_probe_ok("/api/targets/FAKEDLL/data", 200, b"[1, 2]")
        # A bare `{"target": ...}` answered 200 without the work: the
        # sections-key arm in smoke.py refuses an empty-object read, so
        # this probe must carry a non-empty `sections` dict to pass.
        # A target-only body is the {}-for-every-read server this gate
        # was tightened against.
        assert not _full_probe_ok("/api/targets/FAKEDLL/data", 200, b'{"target": "FAKEDLL"}')
        assert not _full_probe_ok("/api/targets/FAKEDLL/data", 200, b'{"sections": {}}')
        assert _full_probe_ok("/api/targets/FAKEDLL/data", 200, b'{"sections": {".text": {}}}')
        assert _full_probe_ok(
            "/api/targets/FAKEDLL/data", 200, b'{"target": "FAKEDLL", "sections": {".text": {}}}'
        )
        assert _full_probe_ok("/api/targets/FAKEDLL/stats", 200, b'{"sections": {".text": {}}}')
        assert not _full_probe_ok("/api/targets/FAKEDLL/functions", 200, b'{"functions": []}')
        assert _full_probe_ok(
            "/api/targets/FAKEDLL/functions", 200, b'{"functions": [], "total": 0}'
        )
        assert not _full_probe_ok("/api/health", 200, b'{"status": "degraded"}')
        assert _full_probe_ok("/api/health", 200, b'{"status": "healthy"}')
        assert not _full_probe_ok("/", 200, b"")
        # Unarmed paths decide nothing: a 200 over a payload no arm names
        # proves no work, so it must refuse rather than pass.
        assert not _full_probe_ok("/api/unknown", 200, b'{"v": 1}')
        assert not _full_probe_ok("/potato", 200, b"")

    def test_each_page_probe_carries_its_own_title(self) -> None:
        """A swapped template answers 200 with the other page's document.

        ``/potato`` served the SPA shell (or any title-less document) passed
        the old absence-only check, so the smoke went green on a server
        whose Potato Mode never rendered. Each page must carry its own
        title and not the other's.
        """
        shell = b"<html><head><title>recoverage</title></head><body>x</body></html>"
        potato = (
            b"<html><head><title>recoverage " + "·".encode() + b" Potato Mode</title></head>"
            b"<body>x</body></html>"
        )
        assert _full_probe_ok("/", 200, shell)
        assert _full_probe_ok("/index.html", 200, shell)
        assert _full_probe_ok("/potato", 200, potato)
        assert not _full_probe_ok("/", 200, potato)
        assert not _full_probe_ok("/potato", 200, shell)
        assert not _full_probe_ok("/potato", 200, b"<html>no title at all</html>")
        assert not _full_probe_ok("/", 200, b"<html>no title at all</html>")

    def test_wait_for_evaluates_once_at_a_zero_timeout(self) -> None:
        """A zero-timeout wait still asks the predicate once."""
        assert wait_for(lambda: True, timeout=0.0) is True
        assert wait_for(lambda: False, timeout=0.0) is False

    def test_wait_for_folds_a_span_past_the_reachable_cap(self, monkeypatch: Any) -> None:
        """A ``1e308`` s timeout asks once instead of polling toward no end.

        The non-finite fold above already gives ``+inf`` the one-probe
        arm; a finite span past ``clock._MAX_SPAN_SECONDS`` polled
        ``0.3`` s at a time toward a deadline no clock reaches (on a
        patched clock advancing per sleep, millions of probes at a
        simulated 1e6 s and counting, the predicate never held and the
        wait never returned).  One span, two answers, only one
        reachable: the fold reads the finite spelling the same way.
        Reaching the assertion is the verdict -- the unpatched form
        never returns here on any clock.
        """
        import recoverage.clock as clock_module

        sleeps: list[float] = []
        monkeypatch.setattr(clock_module, "sleep", sleeps.append)
        probes = [0]

        def never() -> bool:
            probes[0] += 1
            return False

        assert wait_for(never, timeout=1e308) is False
        assert probes[0] == 1, probes
        assert sleeps == [], sleeps
