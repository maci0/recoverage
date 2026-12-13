"""Tests for recoverage.ops — the JSON op worker the relumea backend dispatches.

Every test drives the real command: a request is written to stdin, and the
reply (or refusal) is read off stdout.  The live project view is the one seam a
test replaces: it recompiles the reversed sources, so a fixture would need a
toolchain to produce the numbers the assertions name.  The documents it reads
are real ones, written from ``coverage_fixture``.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
from coverage_fixture import SECTIONS, build_synthetic_coverage, cell, coverage_dir, write_coverage
from typer.testing import CliRunner

from recoverage import documents
from recoverage._paths import coverage_source, project_override
from recoverage.cli import app

runner = CliRunner()

PROJECT = "FAKEDLL"
BINARY = b"MZ synthetic target\x00" * 8
SHA256 = hashlib.sha256(BINARY).hexdigest()


def _project(
    root: Path,
    *,
    target: str = PROJECT,
    sections: dict[str, dict[str, Any]] = SECTIONS,
    document: bool = True,
) -> Path:
    """A rebrew project at *root* with one target and a binary named *target*."""
    (root / "src").mkdir(parents=True, exist_ok=True)
    (root / f"{target}.dll").write_bytes(BINARY)
    (root / "rebrew-project.toml").write_text(
        "[project]\n"
        'name = "live"\n'
        f'default_target = "{target}"\n'
        'shared_dir = ""\n'
        "[compiler]\n"
        'profile = "msvc-6.0"\n'
        'includes = ""\n'
        'libs = ""\n'
        f'[targets."{target}"]\n'
        f'binary = "{target}.dll"\n'
        'reversed_dir = "src"\n'
        f'module = "{target}"\n'
        'format = "pe"\n',
        encoding="utf-8",
    )
    if document:
        write_coverage(coverage_dir(root), target, sections)
    return root


def _load(root: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Make the project's live view the document set just written."""
    snapshots = documents.load_all(coverage_dir(root))
    monkeypatch.setattr(documents, "snapshot_set", lambda _source: (snapshots, (), ()))
    monkeypatch.delenv("RECOVERAGE_SNAPSHOTS", raising=False)
    return root


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A project whose live view is the synthetic document set."""
    return _load(_project(tmp_path), monkeypatch)


#: A section whose only cell is "none": it carries no coverage signal, so the
#: gate skips it instead of failing a project that never recorded it.
UNTRACKED = {
    **SECTIONS,
    ".bss": {
        "va": 0x10003000,
        "size": 0x1000,
        "fileOffset": 0,
        "unitBytes": 16,
        "columns": 8,
        "cells": [cell(0, 16, "none")],
    },
}


def _call(
    request: Mapping[str, Any] | str,
    *args: str,
    op: str = "recoverage.coverage_gate",
) -> tuple[int, str]:
    """Invoke ``ops call`` over stdin, returning the exit code and stdout."""
    body = request if isinstance(request, str) else json.dumps(request)
    result = runner.invoke(app, ["ops", "call", op, *args], input=body)
    return result.exit_code, result.stdout


def _reply(
    request: Mapping[str, Any] | str, *args: str, op: str = "recoverage.coverage_gate"
) -> dict[str, Any]:
    code, out = _call(request, *args, op=op)
    assert code == 0, out
    parsed: dict[str, Any] = json.loads(out)
    return parsed


def _refusal(
    request: Mapping[str, Any] | str, *args: str, op: str = "recoverage.coverage_gate"
) -> dict[str, Any]:
    code, out = _call(request, *args, op=op)
    assert code == 2, out
    body: dict[str, Any] = json.loads(out)
    if body.get("code") == "source-refused":
        assert _schema_errors(body, _contract()["error_response"]) == []
    else:
        assert set(body) == {"error", "code", "detail", "status"}
    return body


def _gate(root: Path, **extra: Any) -> dict[str, Any]:
    return {"project_dir": str(root), "sha256": SHA256, "min_coverage": 0, **extra}


def _export(root: Path, output_format: str = "json") -> dict[str, Any]:
    return {"project_dir": str(root), "sha256": SHA256, "format": output_format}


class TestGate:
    def test_pass(self, project: Path) -> None:
        """.text is 112 of its 4096 bytes; .data is 16 of 1024."""
        reply = _reply(_gate(project, min_coverage=0))
        assert reply["passed"] is True
        assert reply["min_coverage"] == 0.0
        assert [(row["target"], row["section"], row["status"]) for row in reply["results"]] == [
            (PROJECT, ".text", "PASS"),
            (PROJECT, ".data", "PASS"),
        ]
        assert reply["results"][0]["coverage_pct"] == 2.73
        assert reply["results"][1]["coverage_pct"] == 1.56
        assert "reason" not in reply

    def test_failure_is_a_reply_not_a_refusal(self, project: Path) -> None:
        reply = _reply(_gate(project, min_coverage=100))
        assert reply["passed"] is False
        assert [row["status"] for row in reply["results"]] == ["FAIL", "FAIL"]
        assert reply["results"][0]["coverage_pct"] == 2.73

    def test_whole_number_threshold_is_accepted(self, project: Path) -> None:
        reply = _reply(_gate(project, min_coverage=50))
        assert reply["min_coverage"] == 50.0
        assert reply["passed"] is False

    def test_section_filter_narrows_the_verdicts(self, project: Path) -> None:
        reply = _reply(_gate(project, min_coverage=0, section=".text"))
        assert [row["section"] for row in reply["results"]] == [".text"]

    def test_untracked_sections_are_skipped(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """.bss has cells but none of them records a match state."""
        root = _load(_project(tmp_path, sections=UNTRACKED), monkeypatch)
        reply = _reply(_gate(root, min_coverage=0))
        assert reply["passed"] is True
        skipped = [row for row in reply["results"] if row["status"] == "SKIP"]
        assert skipped == [
            {
                "target": PROJECT,
                "section": ".bss",
                "status": "SKIP",
                "reason": "no tracked cells; coverage is not recorded",
            }
        ]

    def test_untracked_section_fails_when_requested(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = _load(_project(tmp_path, sections=UNTRACKED), monkeypatch)
        reply = _reply(_gate(root, min_coverage=0, section=".bss"))
        assert reply["passed"] is False
        assert reply["results"] == [
            {
                "target": PROJECT,
                "section": ".bss",
                "status": "FAIL",
                "reason": "no tracked cells; coverage is not recorded for this section",
            }
        ]

    def test_only_untracked_sections_check_nothing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = _load(_project(tmp_path, sections={".bss": UNTRACKED[".bss"]}), monkeypatch)
        reply = _reply(_gate(root, min_coverage=0))
        assert reply["passed"] is False
        assert reply["reason"] == "no tracked sections; nothing was checked"

    def test_missing_section_checks_nothing(self, project: Path) -> None:
        reply = _reply(_gate(project, min_coverage=0, section=".rodata"))
        assert reply["passed"] is False
        assert reply["reason"] == "no sections matched; nothing was checked"

    def test_threshold_out_of_range(self, project: Path) -> None:
        body = _refusal(_gate(project, min_coverage=200))
        assert body["error"] == "invalid-request"
        assert body["status"] == 400
        assert "min_coverage" in body["detail"]

    def test_negative_threshold(self, project: Path) -> None:
        body = _refusal(_gate(project, min_coverage=-1))
        assert body["error"] == "invalid-request"


class TestExport:
    def test_json(self, project: Path) -> None:
        reply = _reply(_export(project), op="recoverage.coverage_export")
        assert reply["format"] == "json"
        assert reply["content_type"] == "application/json"
        parsed = json.loads(reply["body"])
        assert parsed["total"] == 1
        assert [row["target"] for row in parsed["items"]] == [PROJECT]
        assert set(parsed["items"][0]["sections"]) == {".text", ".data"}

    def test_csv(self, project: Path) -> None:
        reply = _reply(_export(project, "csv"), op="recoverage.coverage_export")
        assert reply["content_type"] == "text/csv; charset=utf-8"
        rows = list(csv.reader(io.StringIO(reply["body"])))
        assert rows[0] == [
            "target",
            "section",
            "size_bytes",
            "total_cells",
            "exact",
            "reloc",
            "near_match",
            "stub",
            "coverage_pct",
        ]
        assert [row[1] for row in rows[1:]] == [".text", ".data"]

    def test_markdown(self, project: Path) -> None:
        reply = _reply(_export(project, "md"), op="recoverage.coverage_export")
        assert reply["content_type"] == "text/markdown; charset=utf-8"
        lines = reply["body"].splitlines()
        assert lines[0] == f"## {PROJECT}"
        assert "| Section | Size | Cells | EXACT | RELOC | NEAR | STUB | Coverage |" in lines
        assert any(line.startswith("| .text") for line in lines)

    @pytest.mark.parametrize("output_format", ["JSON", "yaml", ""])
    def test_unknown_format(self, project: Path, output_format: str) -> None:
        body = _refusal(_export(project, output_format), op="recoverage.coverage_export")
        assert body["error"] == "invalid-request"
        assert body["status"] == 400


class TestTargetResolution:
    def test_nfd_config_target_name_resolves_by_digest(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A target the config spells decomposed still resolves by digest.

        The snapshot keys are NFC (``documents`` derives them so from
        the coverage filename); the config table spells its keys as
        written, and a project authored on a decomposing filesystem
        writes the NFD form.  Resolution handed that spelling to the
        snapshot lookup verbatim and missed a target that is there —
        coverage-not-found for an existing target — while the digest
        check joined its table on the same bytes and hit.  Each join
        now composes on its own side.
        """
        import unicodedata as _ud

        decomposed = _ud.normalize("NFD", _ud.normalize("NFC", "caféDLL"))
        root = _load(_project(tmp_path, target=decomposed), monkeypatch)
        reply = _reply(_gate(root, min_coverage=0))
        assert reply["passed"] is True
        # The gate prints the snapshot's (composed) key, its own spelling.
        assert {row["target"] for row in reply["results"]} == {_ud.normalize("NFC", decomposed)}

    def test_unknown_digest(self, project: Path) -> None:
        request = {**_gate(project), "sha256": "0" * 64}
        body = _refusal(request)
        assert body["error"] == "target-not-found", body
        assert body["status"] == 404

    @pytest.mark.parametrize("digest", ["abc", "A" * 64, "g" * 64])
    def test_malformed_digest(self, project: Path, digest: str) -> None:
        body = _refusal({**_gate(project), "sha256": digest})
        assert body["error"] == "invalid-request"
        assert "sha256" in body["detail"]

    def test_missing_document(self, project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(documents, "snapshot_set", lambda _source: ({}, (), ()))
        body = _refusal(_gate(project))
        assert body["error"] == "coverage-not-found"
        assert body["status"] == 404

    def test_unreadable_document(self, project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            documents,
            "snapshot_set",
            lambda _source: ({}, (("coverage-FAKEDLL.toml", PROJECT, "bad"),), ()),
        )
        body = _refusal(_gate(project))
        assert body["error"] == "engine-error"
        assert body["status"] == 500
        assert "unreadable" in body["detail"]

    def test_a_success_is_logged_with_duration(self, project: Path) -> None:
        """A 200 ``ops call`` logs once on stderr: op, status, and how long it took.

        Every refusal already logged; a success was silent, so an operator
        could not tell a healthy ``ops call`` run from a hung one, nor time
        it, from stderr alone (`ops serve` answers this from rebrew's access
        line).  `ops call` attaches its own handler with propagate off, so
        the line is pinned the way `test_call_dispatch_failure_is_a_stamped_stderr_line`
        pins the refusal arm: rendered on stderr, structured fields present,
        stdout carrying the reply alone.
        """
        result = runner.invoke(
            app,
            ["ops", "call", "recoverage.coverage_gate"],
            input=json.dumps(_gate(project, min_coverage=0)),
        )
        assert result.exit_code == 0
        assert '"passed": true' in result.stdout
        assert "recoverage.coverage_gate ok (200)" in result.stderr
        assert "event=" in result.stderr
        assert "ops_ok" in result.stderr
        assert "duration_ms" in result.stderr

    def test_a_broken_clock_omits_the_success_duration_too(
        self, project: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A NaN monotonic read on the success arm omits duration, never NaN.

        The refusal arms already routed through ``_op_duration_ms``; the
        success line rounded raw ``monotonic()`` arithmetic, so a broken
        read wrote ``nanms`` in prose and a non-JSON ``NaN`` in the
        structured fields, and a backwards step wrote a negative time.
        """
        from recoverage import clock

        reads = iter([0.0, float("nan")])
        monkeypatch.setattr(clock, "monotonic", lambda: next(reads, float("nan")))
        result = runner.invoke(
            app,
            ["ops", "call", "recoverage.coverage_gate"],
            input=json.dumps(_gate(project, min_coverage=0)),
        )
        assert result.exit_code == 0, result.stdout
        assert "recoverage.coverage_gate ok (200)" in result.stderr
        assert "nanms" not in result.stderr
        assert "duration_ms=null" in result.stderr

    def test_a_server_refusal_is_logged(
        self, project: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A 5xx refusal raises no exception the worker logs, so dispatch names it once."""
        monkeypatch.setattr(
            documents,
            "snapshot_set",
            lambda _source: ({}, (("coverage-FAKEDLL.toml", PROJECT, "bad"),), ()),
        )
        with caplog.at_level("ERROR", logger="recoverage"):
            detail = _refusal(_gate(project))["detail"]
        (record,) = [r for r in caplog.records if r.name == "recoverage"]
        assert record.levelname == "ERROR"
        assert record.getMessage() == f"recoverage.coverage_gate refused (500): {detail}"

    def test_an_engine_failure_is_logged_once_with_its_cause(
        self, project: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        from recoverage import ops

        def broken(*_args: object) -> None:
            raise RuntimeError("boom")

        monkeypatch.setattr(ops, "_target_stats", broken)
        with caplog.at_level("ERROR", logger="recoverage"):
            body = _refusal(_gate(project))
        assert body["detail"] == "recoverage.coverage_gate failed; the worker log has the cause"
        (record,) = [r for r in caplog.records if r.name == "recoverage"]
        assert record.getMessage() == "recoverage.coverage_gate failed"
        assert record.exc_info and record.exc_info[0] is RuntimeError
        fields = record.__dict__["log_fields"]
        assert fields["event"] == "ops_failed"
        assert fields["status"] == 500
        assert fields["code"] == body["error"]
        assert isinstance(fields["duration_ms"], float)

    def test_a_refusal_is_logged_with_status_and_duration(
        self, project: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A 5xx refusal carries the same pivot fields as ``ops_ok``.

        Success logged status+duration; every refusal logged only op (and
        code on one arm), so an operator filtering structured fields for
        slow/failing ops found successes but not the failures they were
        hunting -- the MELT pivot broke exactly on the lines that matter.
        """
        monkeypatch.setattr(
            documents,
            "snapshot_set",
            lambda _source: ({}, (("coverage-FAKEDLL.toml", PROJECT, "bad"),), ()),
        )
        with caplog.at_level("ERROR", logger="recoverage"):
            body = _refusal(_gate(project))
        (record,) = [r for r in caplog.records if r.name == "recoverage"]
        fields = record.__dict__["log_fields"]
        assert fields["event"] == "ops_refused"
        assert fields["status"] == 500
        assert fields["code"] == body["error"]
        assert isinstance(fields["duration_ms"], float)

    def test_a_broken_clock_omits_duration_rather_than_poisoning_the_line(
        self, project: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A non-finite clock read omits ``duration_ms``; it never writes NaN."""
        from recoverage import ops

        assert ops._op_duration_ms(float("nan")) is None
        # The subtraction itself refuses an oversize int beside a float start
        # instead of raising OverflowError before finite_duration can see it.
        from recoverage import clock as _clock_mod

        monkeypatch.setattr(_clock_mod, "monotonic", lambda: 10**400)
        assert ops._op_duration_ms(0.0) is None
        # Integration arm, driven clock: started reads 0.0, duration reads NaN.
        from recoverage import clock

        reads = iter([0.0, float("nan")])
        monkeypatch.setattr(clock, "monotonic", lambda: next(reads, float("nan")))
        monkeypatch.setattr(
            documents,
            "snapshot_set",
            lambda _source: ({}, (("coverage-FAKEDLL.toml", PROJECT, "bad"),), ()),
        )
        with caplog.at_level("ERROR", logger="recoverage"):
            body = _refusal(_gate(project))
        (record,) = [r for r in caplog.records if r.name == "recoverage"]
        fields = record.__dict__["log_fields"]
        assert body["status"] == 500
        assert fields["status"] == 500
        assert fields["duration_ms"] is None

    def test_a_broken_clock_on_the_success_arm_omits_duration(
        self, project: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """The ``ops_ok`` arm reads duration through the same refusal.

        A NaN/inf/negative read, or an int past float range beside the
        float start, used to render ``nanms`` and file a NaN structured
        field on success while every refusal omitted it -- and the
        oversize read raised ``OverflowError`` out of ``dispatch``
        after the reply was built.  Success now omits ``duration_ms``
        and renders ``?ms``, exactly as a refusal does.
        """
        from recoverage import clock, ops

        monkeypatch.setattr(ops, "_answer", lambda *_args: {"ok": True})
        for broken in (float("nan"), float("inf"), 10**400):
            caplog.clear()
            reads = iter([0.0, broken])
            monkeypatch.setattr(clock, "monotonic", lambda reads=reads: next(reads, 0.0))
            with caplog.at_level("INFO", logger="recoverage"):
                status, _body = ops.dispatch(ops.WorkerConfig(), "recoverage.coverage_gate", b"{}")
            assert status == 200
            (record,) = [r for r in caplog.records if r.name == "recoverage"]
            fields = record.__dict__["log_fields"]
            assert fields["event"] == "ops_ok"
            assert fields["duration_ms"] is None
            assert "nan" not in record.getMessage()
            assert "inf" not in record.getMessage().replace("information", "")

    def test_an_engine_failure_is_logged_once_beside_a_polling_watcher(
        self, project: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A healthy live-reload watcher polling while the op fails adds no record.

        The watcher's waits are injected: each ``step`` lets one poll run, and
        ``polled`` says it ran, so a poll lands inside the captured window by
        construction rather than by timing.
        """
        import threading

        from recoverage import api, ops

        step, polled = threading.Event(), threading.Event()

        def _wait(stop: threading.Event) -> bool:
            step.wait()
            step.clear()
            return not stop.is_set()

        def _poll() -> None:
            polled.set()

        def broken(*_args: object) -> None:
            raise RuntimeError("boom")

        monkeypatch.setattr(api, "_db_watcher_wait", _wait)
        monkeypatch.setattr(api, "_snapshot_db_mtime", _poll)
        monkeypatch.setattr(ops, "_target_stats", broken)
        api._ensure_db_watcher()
        try:
            assert polled.wait(timeout=5), "the watcher never took its baseline"
            with caplog.at_level("DEBUG", logger="recoverage"):
                polled.clear()
                step.set()
                assert polled.wait(timeout=5), "the injected poll never ran"
                _refusal(_gate(project))
                polled.clear()
                step.set()
                assert polled.wait(timeout=5), "the injected poll never ran"
        finally:
            api._DB_WATCHER_STOP.set()
            step.set()
            api._stop_db_watcher()
        (record,) = [r for r in caplog.records if r.name == "recoverage" and r.levelno >= 40]
        assert record.getMessage() == "recoverage.coverage_gate failed"

    def test_a_client_refusal_is_not_logged(
        self, project: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        with caplog.at_level("DEBUG", logger="recoverage"):
            assert _refusal({**_gate(project), "sha256": "0" * 64})["status"] == 404
        assert [r for r in caplog.records if r.name == "recoverage"] == []

    @pytest.mark.skipif(
        os.name != "posix" or os.geteuid() == 0, reason="needs a directory mode root ignores"
    )
    def test_unreadable_target_names_no_absolute_path(self, tmp_path: Path) -> None:
        root = _project(tmp_path / "project", document=False).resolve()
        (root / "src").chmod(0)
        try:
            body = _refusal(_gate(root))
        finally:
            (root / "src").chmod(0o755)
        assert body["status"] == 500
        assert str(root) not in body["detail"]
        assert "src/rebrew-functions.toml" in body["detail"]

    @pytest.mark.parametrize("op", ["recoverage.coverage_gate", "recoverage.coverage_export"])
    def test_a_source_the_person_can_correct_is_a_422_naming_file_and_line(
        self, tmp_path: Path, op: str
    ) -> None:
        """rebrew refuses a source holding a metadata tag (`SourceRefusal`).

        The request's source is the person's to fix, so the answer is 422
        `source-refused` naming the file and line, a code the backend passes
        through; `invalid-request` reads there as a request it built wrong
        (D-engines10-720).
        """
        root = _project(tmp_path / "project", document=False).resolve()
        (root / "src" / "fn.c").write_text(
            "int f(void) { return 0; }\n/* ORIGIN: GAME */\n", encoding="utf-8"
        )
        request = _gate(root) if op.endswith("gate") else _export(root)
        body = _refusal(request, op=op)
        assert body["status"] == 422, body
        assert body["error"] == "source-refused"
        assert "src/fn.c:2" in body["detail"]
        assert (body["file"], body["line"]) == ("src/fn.c", 2)
        assert str(root) not in body["detail"]


class TestProjectConfinement:
    def test_relative_project_dir(self, project: Path) -> None:
        body = _refusal({**_gate(project), "project_dir": "relative"})
        assert body["error"] == "invalid-request"
        assert "absolute" in body["detail"]

    def test_not_a_rebrew_project(self, tmp_path: Path) -> None:
        empty = tmp_path / "empty"
        empty.mkdir()
        body = _refusal(_gate(empty))
        assert body["error"] == "invalid-request"
        assert "rebrew-project.toml" in body["detail"]

    @pytest.mark.parametrize("scope", ["project", f"targets.{PROJECT}"])
    def test_direct_path_refuses_custom_address_comments(self, project: Path, scope: str) -> None:
        config = project / "rebrew-project.toml"
        with config.open("a", encoding="utf-8") as handle:
            handle.write(
                f"\n[{scope}.address_comments]\n"
                "regex = 'TAG (?P<module>[A-Z]+) (?P<va>0x[0-9]+)'\n"
                'template = "/* TAG $module $va */"\n'
            )
        body = _refusal(_gate(project))
        assert body["status"] == 400
        assert body["error"] == "invalid-request"
        assert "address_comments.regex" in body["detail"]

    def test_outside_the_workspace(self, project: Path) -> None:
        other = project.with_name(f"{project.name}-outside")
        other.mkdir()
        body = _refusal(_gate(project), "--workspace", str(other))
        assert body["error"] == "invalid-request"
        assert "workspace" in body["detail"]

    def test_workspace_must_be_absolute(self, project: Path) -> None:
        code, _out = _call(_gate(project), "--workspace", "relative")
        assert code == 2

    def test_a_misspelled_recoverage_variable_is_a_startup_refusal(
        self, project: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``ops call`` validates the environment like ``ops serve`` and
        every dashboard command: a misspelled name must not read as
        applied while the worker serves live projects.  The refusal is on
        stderr, never the stdout reply channel."""
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS_PATH", "/tmp/other")
        body = json.dumps(_gate(project, min_coverage=0))
        result = runner.invoke(app, ["ops", "call", "recoverage.coverage_gate"], input=body)
        assert result.exit_code == 2
        assert "RECOVERAGE_SNAPSHOTS_PATH" in result.output
        assert "Traceback" not in result.output
        assert '"passed"' not in result.stdout

    def test_a_padded_snapshots_variable_is_a_startup_refusal(
        self, project: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", f"  {project.parent}  ")
        body = json.dumps(_gate(project, min_coverage=0))
        result = runner.invoke(app, ["ops", "call", "recoverage.coverage_gate"], input=body)
        assert result.exit_code == 2
        assert "RECOVERAGE_SNAPSHOTS" in result.output
        assert "leading or trailing whitespace" in result.output
        assert '"passed"' not in result.stdout

    def test_workspace_containing_the_project(self, project: Path) -> None:
        reply = _reply(_gate(project, min_coverage=0), "--workspace", str(project.parent))
        assert reply["passed"] is True

    def test_a_set_but_empty_workspace_variable_is_a_startup_refusal(
        self, project: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Typer drops a set-but-empty envvar, reading as no workspace.

        ``RECOVERAGE_OPS_WORKSPACE=''`` therefore trusted any project
        path a request named instead of refusing the malformed value;
        ``ops call`` reads it directly now, like ``ops serve``.
        """
        monkeypatch.setenv("RECOVERAGE_OPS_WORKSPACE", "")
        body = json.dumps(_gate(project, min_coverage=0))
        result = runner.invoke(app, ["ops", "call", "recoverage.coverage_gate"], input=body)
        assert result.exit_code == 2
        assert "RECOVERAGE_OPS_WORKSPACE" in result.output
        assert '"passed"' not in result.stdout

    def test_a_workspace_named_with_a_unicode_space_is_not_padding(self, project: Path) -> None:
        """A directory whose name opens with U+00A0 is a name, not padding.

        The padded-spelling refusal trims only the ASCII whitespace run
        (``config.strip_ascii_whitespace``), so a workspace directory
        legitimately named ``<NBSP>ws`` resolves whole instead of being
        refused as whitespace-bearing by a bare ``str.strip()``.
        """
        inside = project.parent / "\u00a0ws"
        inside.mkdir()
        body = json.dumps(_gate(project, min_coverage=0))
        result = runner.invoke(
            app,
            ["ops", "call", "recoverage.coverage_gate", "--workspace", str(inside)],
            input=body,
        )
        assert result.exit_code == 2  # the project is outside the workspace, not a bad value
        assert "whitespace-bearing" not in result.output
        assert "inside" in result.output

    def test_a_bad_log_level_is_a_startup_refusal(
        self, project: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``RECOVERAGE_LOG_LEVEL`` is read by the attached handler, so a
        value no level parses must refuse at startup on stderr -- the
        same refusal ``ops serve`` gives through ``cli._ops_logging`` --
        rather than dispatch at a level nobody chose.  The refusal never
        touches the stdout reply channel."""
        monkeypatch.setenv("RECOVERAGE_LOG_LEVEL", "bogus-xyz")
        body = json.dumps(_gate(project, min_coverage=0))
        result = runner.invoke(app, ["ops", "call", "recoverage.coverage_gate"], input=body)
        assert result.exit_code == 2
        assert "RECOVERAGE_LOG_LEVEL" in result.output
        assert "Traceback" not in result.output
        assert '"passed"' not in result.stdout


class TestRequests:
    def test_call_dispatch_failure_is_a_stamped_stderr_line(
        self, project: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``ops call`` routes a 500 dispatch refusal to a stamped stderr line.

        The reply envelope on stdout already names the refusal; the log line
        is the grep target on stderr. It must render (not lastResort) with
        the structured fields, and stdout must stay the reply channel alone.
        The fixture serves from memory, so the refusal is provoked the way
        ``test_a_server_refusal_is_logged`` provokes it.
        """
        monkeypatch.setattr(
            documents,
            "snapshot_set",
            lambda _source: ({}, (("coverage-FAKEDLL.toml", PROJECT, "bad"),), ()),
        )
        result = runner.invoke(
            app, ["ops", "call", "recoverage.coverage_gate"], input=json.dumps(_gate(project))
        )
        assert result.exit_code == 2
        assert '"status": 500' in result.stdout
        assert "refused (500)" in result.stderr
        assert "event=" in result.stderr
        assert "ops_refused" in result.stderr
        assert "[rid=" in result.stderr

    def test_unknown_op(self, project: Path) -> None:
        body = _refusal(_gate(project), op="recoverage.nope")
        assert body["error"] == "unknown-op"
        assert body["status"] == 404

    def test_unknown_op_detail_cut_keeps_combining_mark(self, project: Path) -> None:
        # An op name whose 400th code point lands before a combining mark:
        # the refusal detail must carry the mark with its base character,
        # not sever the NFD grapheme at the cap.
        from recoverage.ops import DETAIL_MAX_CHARS, _bounded

        combining_acute = "́"
        # The detail ("unknown op: " and the name) exceeds the cap, with the base
        # at position 399 and its combining mark at 400: the cut must carry the
        # mark with it.  The cap applies to the whole detail, not the name alone.
        prefix = "unknown op: "
        op = "x" * (DETAIL_MAX_CHARS - 1 - len(prefix)) + "e" + combining_acute + "tail"
        body = _refusal(_gate(project), op=op)
        assert body["error"] == "unknown-op"
        assert body["detail"].endswith("e" + combining_acute)
        assert _bounded(prefix + op).endswith("e" + combining_acute)

    def test_unknown_op_detail_cut_keeps_zwj(self, project: Path) -> None:
        from recoverage.ops import DETAIL_MAX_CHARS, _bounded

        woman_technologist = "👩‍💻"
        # The base lands at 398 of the detail, the ZWJ at 399, the joined glyph
        # past the cap: the cut must carry the whole sequence, not end on the joiner.
        prefix = "unknown op: "
        op = "x" * (DETAIL_MAX_CHARS - 2 - len(prefix)) + woman_technologist + "tail"
        body = _refusal(_gate(project), op=op)
        assert body["error"] == "unknown-op"
        assert body["detail"].endswith(woman_technologist)
        assert _bounded(prefix + op).endswith(woman_technologist)

    def test_bounded_keeps_a_non_breaking_space(self) -> None:
        # ``" ".join(text.split())`` split on the whole Unicode whitespace
        # set, so a detail holding a non-breaking space read back with an
        # ordinary one and a detail that was only one became empty.  The
        # collapse now splits on ASCII whitespace plus the line
        # terminators only.
        from recoverage.ops import _bounded

        assert _bounded("a\u00a0b") == "a\u00a0b"
        assert _bounded("\u00a0") == "\u00a0"
        assert _bounded("a\u2028b") == "a b"
        assert _bounded("a\nb  c") == "a b c"

    @pytest.mark.parametrize("body", ["not json", "", '{"a": }'])
    def test_not_json(self, project: Path, body: str) -> None:
        refusal = _refusal(body)
        assert refusal["error"] == "invalid-request"
        assert "JSON" in refusal["detail"]

    def test_missing_field(self, project: Path) -> None:
        body = _refusal({"project_dir": str(project), "sha256": SHA256})
        assert body["error"] == "invalid-request"
        assert "min_coverage" in body["detail"]

    def test_unknown_field(self, project: Path) -> None:
        body = _refusal(_gate(project, min_coverage=0, extra=True))
        assert body["error"] == "invalid-request"
        assert "extra" in body["detail"]

    def test_wrong_type(self, project: Path) -> None:
        body = _refusal(_gate(project, min_coverage="50"))
        assert body["error"] == "invalid-request"
        assert "min_coverage" in body["detail"]

    def test_a_repeated_key_is_refused(self, project: Path) -> None:
        """One spelling per field: a parser that keeps either copy is guessing."""
        good = json.dumps(_gate(project))
        repeated = good[:-1] + ', "sha256": "' + "0" * 64 + '"}'
        body = _refusal(repeated)
        assert body["error"] == "invalid-request"
        assert "sha256" in body["detail"]
        nested = {**_gate(project), "coverage_input": {"a": 1}}
        body = _refusal(json.dumps(nested).replace('{"a": 1}', '{"a": 1, "a": 2}'))
        assert body["error"] == "invalid-request"

    def test_request_must_be_an_object(self, project: Path) -> None:
        body = _refusal("[1, 2]")
        assert body["error"] == "invalid-request"


class TestProjectOverride:
    """A request's project wins over RECOVERAGE_SNAPSHOTS for its own call."""

    def test_coverage_source_prefers_the_override(
        self, project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        exported = tmp_path / "offline"
        exported.mkdir()
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(exported))
        with project_override(project):
            assert coverage_source() == project

    def test_load_all_sees_the_requested_project(
        self, project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        exported = tmp_path / "offline"
        exported.mkdir()
        seen: list[Path] = []
        original = documents.load_all
        snapshots = original(coverage_dir(project))

        def fake_snapshot_set(source: Path) -> tuple[Mapping[str, Any], Any, Any]:
            seen.append(source)
            return snapshots, (), ()

        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(exported))
        monkeypatch.setattr(documents, "snapshot_set", fake_snapshot_set)
        reply = _reply(_gate(project, min_coverage=0))
        assert reply["passed"] is True
        assert seen == [project.resolve()]


def test_map_matches_dashboard_and_json_export(project: Path) -> None:
    request = {"project_dir": str(project), "sha256": SHA256}
    result = _reply(request, op="recoverage.coverage_map")
    exported = _reply(_export(project), op="recoverage.coverage_export")
    row = json.loads(exported["body"])["items"][0]
    assert result["stats"] == {k: v for k, v in row.items() if k != "target"}
    assert result["sections"][".text"]["cells"]
    assert result["section_cell_stats"][".text"]["total_cells"] == len(
        result["sections"][".text"]["cells"]
    )


def test_decomp_dev_export_uses_rebrew_report(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import rebrew.coverage.report

    def report(cfg: Any, *, trusted: Any = None) -> tuple[dict[str, Any], dict[str, Any]]:
        assert cfg.target_name == PROJECT
        assert trusted is None
        return {"version": 2, "measures": {}, "units": []}, {}

    monkeypatch.setattr(rebrew.coverage.report, "decomp_dev_report", report)
    result = _reply(_export(project, "decomp.dev"), op="recoverage.coverage_export")
    assert result["content_type"] == "application/json"
    assert result["body"] == json.dumps({"version": 2, "measures": {}, "units": []}, indent=2)


def test_decomp_dev_export_real_project(tmp_path: Path) -> None:
    """The wire body is Rebrew's real objdiff report, not cell coverage."""
    import shutil

    from rebrew.config import load_config
    from rebrew.coverage.report import generate_decomp_dev_report

    retained = next(
        (
            parent / "rebrew-test-projects/bench-rebrew"
            for parent in Path(__file__).resolve().parents
            if (parent / "rebrew-test-projects/bench-rebrew").is_dir()
        ),
        Path(),
    )
    if not (retained / "original/bench.exe").is_file():
        if retained != Path():
            # The retained directory is present but its binary is not: a
            # partial fixture. Skipping here would merge the real-project
            # decomp.dev verdict as passed when the comparison never reached
            # its input -- the same refusal test_ops_retained.py makes for
            # the retained-vs-live comparison. A wholly absent fixture
            # still skips: CI carries none by design.
            pytest.fail(
                "retained rebrew-test-projects fixture is incomplete: "
                f"{retained} has no original/bench.exe; restore the "
                "retained fixture or the decomp.dev real-project check "
                "has not run"
            )
        pytest.skip(
            "retained rebrew-test-projects fixture is unavailable; "
            "clone it beside this tree (a sibling rebrew-test-projects/bench-rebrew) "
            "and re-run, or the decomp.dev real-project check runs nowhere"
        )
    root = tmp_path / "project"
    shutil.copytree(retained, root, ignore=shutil.ignore_patterns(".rebrew", "*.lock"))
    binary = root / "original/bench.exe"
    # Streamed digest: a retained project binary need not be held whole
    # beside the report this check is about to build.
    hasher = hashlib.sha256()
    with binary.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            hasher.update(chunk)
    digest = hasher.hexdigest()
    output = tmp_path / "report.json"
    summary = generate_decomp_dev_report(load_config(root, target="bench"), output)
    expected = json.loads(output.read_text(encoding="utf-8"))
    reply = _reply(
        {"project_dir": str(root), "sha256": digest, "format": "decomp.dev"},
        op="recoverage.coverage_export",
    )
    report = json.loads(reply["body"])
    assert reply["format"] == "decomp.dev"
    assert reply["content_type"] == "application/json"
    assert report == expected
    assert set(report) == {"version", "measures", "units"}
    assert report["version"] == 2
    measures = report["measures"]
    assert measures["total_functions"] == summary["total_functions"] > 0
    assert measures["matched_functions"] == summary["matched_functions"]
    assert measures["total_code"] == summary["total_code"] > 0
    assert measures["matched_code"] == summary["matched_code"]
    assert isinstance(report["units"], list)
    assert len(report["units"]) == summary["units"] > 0
    for unit in report["units"]:
        assert isinstance(unit["name"], str)
        assert isinstance(unit["measures"], dict)
        assert unit["functions"]
        for function in unit["functions"]:
            assert isinstance(function["name"], str)
            assert isinstance(function["address"], int)
            assert function["size"] > 0
            assert 0 <= function["fuzzy_match_percent"] <= 100


def test_gate_metric_requires_verified_evidence(project: Path) -> None:
    assert _reply(_gate(project))["metric"] == "identified"
    assert _refusal(_gate(project, metric="verified"))["status"] == 409
    assert _refusal(_gate(project, metric="other"))["status"] == 400


#: The backend's dispatch contract, copied verbatim (tests/fixtures/dispatch/NOTE.txt).
CONTRACT_PATH = Path(__file__).parent / "fixtures" / "dispatch" / "recoverage.schema.json"

_SCHEMA_TYPES: dict[str, tuple[type, ...]] = {
    "object": (dict,),
    "array": (list,),
    "string": (str,),
    "integer": (int,),
    "number": (int, float),
    "boolean": (bool,),
}


_CONTRACT: dict[str, Any] = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))


def _contract() -> dict[str, Any]:
    # Loaded once at import, but handed out as a deep copy: the cached
    # dict is shared state every test in this module reads, so returning
    # it bare let one test's mutation (clearing ``ops``, rebinding
    # ``max_request_bytes``) silently rewrite every later verdict in the
    # same process -- a gate that passes because its workload was edited
    # under it. The copy keeps the load-once saving the cache exists for
    # while each caller judges the pinned file's contents.
    import copy

    return copy.deepcopy(_CONTRACT)


def _schema_errors(value: Any, schema: Mapping[str, Any], where: str = "$") -> list[str]:
    """Where *value* breaks the JSON-schema subset the contract uses: types, properties, items."""
    kind = schema.get("type")
    if kind is not None:
        wanted = _SCHEMA_TYPES[kind]
        if not isinstance(value, wanted) or (kind != "boolean" and isinstance(value, bool)):
            return [f"{where} is not {kind}"]
    errors: list[str] = []
    if isinstance(value, dict):
        properties = schema.get("properties", {})
        errors += [f"{where} lacks {key}" for key in schema.get("required", ()) if key not in value]
        for key, item in value.items():
            if key in properties:
                errors += _schema_errors(item, properties[key], f"{where}.{key}")
            elif schema.get("additionalProperties") is False:
                errors.append(f"{where}.{key} is not in the contract")
            elif isinstance(schema.get("additionalProperties"), dict):
                errors += _schema_errors(item, schema["additionalProperties"], f"{where}.{key}")
    if isinstance(value, list) and "items" in schema:
        for index, item in enumerate(value):
            errors += _schema_errors(item, schema["items"], f"{where}[{index}]")
    return errors


def _required(cls: type) -> set[str]:
    from dataclasses import MISSING, fields, is_dataclass

    assert is_dataclass(cls)

    return {
        spec.name
        for spec in fields(cls)
        if spec.default is MISSING and spec.default_factory is MISSING
    }


class TestMetricsCountsStayInRange:
    """Counters are counts: a finish/reclassify with no matching count reads 0.

    ``RequestStats.finish`` without ``start`` drove ``in_flight`` to -1, and
    ``reclassify`` from a status never counted drove ``errors`` outside
    ``[0, total]`` (``error_rate: -1.0`` on one 200).  The gauges clamp at
    zero the way ``ConnectionStats.release`` already did, and a reclassify
    whose old bucket holds nothing decides nothing.
    """

    def test_finish_without_start_never_goes_negative(self) -> None:
        from recoverage.metrics import RegenStats, RequestStats

        requests = RequestStats()
        requests.finish("/x", 200, 1.0)
        assert requests.snapshot()["in_flight"] == 0
        regen = RegenStats()
        regen.finish(True, 1.0)
        assert regen.snapshot()["in_flight"] == 0

    def test_reclassify_from_an_uncounted_status_moves_nothing(self) -> None:
        from recoverage.metrics import RequestStats

        stats = RequestStats()
        stats.finish("/x", 200, 1.0)
        stats.reclassify("/x", 500, 200)
        snap = stats.snapshot()
        assert snap["errors"] == 0
        assert snap["error_rate"] == 0.0
        assert snap["by_status"] == {"2xx": 1}
        fresh = RequestStats()
        fresh.reclassify("/x", 200, 500)
        assert fresh.snapshot()["errors"] == 0
        assert fresh.snapshot()["total"] == 0

    def test_a_legitimate_reclassify_still_moves_the_error(self) -> None:
        from recoverage.metrics import RequestStats

        stats = RequestStats()
        stats.start()
        stats.finish("/x", 200, 1.0)
        stats.reclassify("/x", 200, 503)
        snap = stats.snapshot()
        assert snap["errors"] == 1
        assert snap["error_rate"] == 1.0
        assert snap["by_status"] == {"5xx": 1}
        # A second reclassify of the same request: its 2xx bucket is empty.
        stats.reclassify("/x", 200, 503)
        assert stats.snapshot()["errors"] == 1

    def test_a_bool_duration_is_not_a_measured_sample(self) -> None:
        """``finite_duration(True)`` read 1 ms: ``bool`` is an ``int``
        subclass ``math.isfinite`` takes, so a flags-as-duration caller
        filed a measured 1 ms sample (mean 1.0, window full) instead of
        the inconclusive read the non-finite arm gives it."""
        from recoverage.metrics import RegenStats, RequestStats

        requests = RequestStats()
        requests.start()
        requests.finish("/x", 200, True)
        snap = requests.snapshot()
        assert snap["invalid_durations"] == 1
        assert snap["mean_ms"] is None
        assert snap["max_ms"] is None
        assert snap["p95_ms"] is None
        assert snap["latency_window"] == 0
        regen = RegenStats()
        regen.finish(True, True)
        assert regen.snapshot()["last_duration_ms"] is None

    def test_a_non_int_status_buckets_as_0xx_not_an_exception(self) -> None:
        """``status_bucket(200.7)`` raised TypeError indexing the bucket
        table with a float ``// 100`` -- on the request path, which is
        counted through ``finish``. A status deciding no class files
        under ``0xx`` beside the negatives, so the counts reconcile."""
        from recoverage import metrics
        from recoverage.metrics import RequestStats

        assert metrics.status_bucket(200.7) == "0xx"  # ty: ignore[invalid-argument-type]
        assert metrics.status_bucket("200") == "0xx"  # ty: ignore[invalid-argument-type]
        assert metrics.status_bucket(True) == "0xx"
        stats = RequestStats()
        stats.finish("/x", 200.7, 1.0)  # ty: ignore[invalid-argument-type]
        assert stats.snapshot()["by_status"] == {"0xx": 1}
        # The error arm agrees with the bucket arm: ``"200" >= 500`` raised
        # TypeError out of finish/reclassify (the request path) even though
        # the bucket arm already filed the value under 0xx. A non-int
        # status files under 0xx and moves no error count, in both arms.
        assert metrics._is_error_status(503) is True
        assert metrics._is_error_status(200) is False
        assert metrics._is_error_status("503") is False  # ty: ignore[invalid-argument-type]
        assert metrics._is_error_status(503.9) is False  # ty: ignore[invalid-argument-type]
        assert metrics._is_error_status(True) is False
        for bad_status in ("200", True, 200.7):
            stats = RequestStats()
            stats.finish("/x", bad_status, 1.0)  # ty: ignore[invalid-argument-type]
            snap = stats.snapshot()
            assert snap["by_status"] == {"0xx": 1}, bad_status
            assert snap["errors"] == 0, bad_status
        stats = RequestStats()
        stats.finish("/x", "200", 1.0)  # ty: ignore[invalid-argument-type]
        stats.reclassify("/x", "200", 503)  # ty: ignore[invalid-argument-type]
        assert stats.snapshot()["errors"] == 1
        assert stats.snapshot()["by_status"] == {"5xx": 1}

    def test_a_cap_past_the_exact_integer_range_reads_as_no_cap(self) -> None:
        """A cap of ``10**30`` was spelled verbatim in ``/api/health``.

        ``json.dumps`` writes it exactly, but a reader parsing numbers as
        doubles (the SPA, any JS monitor) rounds it -- ``9007199254740993``
        reads back as ``9007199254740992`` -- so the health block named a
        cap the process never enforced. Past 2**53 the cap reads as 0,
        the no-cap-configured spelling; the enforced caps (<= 65536)
        are far below it and unaffected.
        """
        from recoverage.metrics import ConnectionStats

        stats = ConnectionStats()
        stats.set_limit(10**30)
        assert stats.snapshot()["max"] == 0
        stats.set_limit(2**53 + 1)
        assert stats.snapshot()["max"] == 0
        stats.set_limit(128)
        assert stats.snapshot()["max"] == 128
        assert stats.admit(128) is True

    def test_a_nan_connection_cap_admits_nothing_and_spells_no_nan(self) -> None:
        """``open >= nan`` is always False, so a NaN cap admitted without
        bound while the snapshot carried ``max: NaN``, which no JSON
        reader accepts. An out-of-shape cap reads as 0 (no cap configured),
        the spelling a process that never reached ``serve`` already uses."""
        import math

        from recoverage.metrics import ConnectionStats

        stats = ConnectionStats()
        assert stats.admit(math.nan) is False  # ty: ignore[invalid-argument-type]
        assert stats.snapshot() == {"open": 0, "max": 0, "refused": 1}
        stats.set_limit(math.inf)  # ty: ignore[invalid-argument-type]
        assert stats.snapshot()["max"] == 0
        stats.set_limit(-1)
        assert stats.admit(2) is True
        assert stats.snapshot()["max"] == 2


class TestOpsErrorDetail:
    """OpsError.detail is the stored message; SourceRefused keeps .reason beside it."""

    def test_detail_mirrors_the_message_for_every_subclass(self) -> None:
        from recoverage.ops import ConflictError, InvalidRequestError, NotFoundError, OpsError

        for exc in [
            OpsError("boom"),
            InvalidRequestError("bad"),
            NotFoundError("no", code="target-not-found"),
            ConflictError("stale"),
        ]:
            assert exc.detail == str(exc)
            assert exc.code and exc.status

    def test_source_refused_keeps_reason_beside_prefixed_detail(self) -> None:
        from recoverage.ops import SourceRefusedError

        exc = SourceRefusedError("missing header")
        assert exc.reason == "missing header"
        assert exc.detail == "a source cannot be read for coverage: missing header"
        assert str(exc) == exc.detail


class TestDispatchContract:
    """What recoverage serves against the backend's pinned dispatch contract."""

    def test_every_contract_op_is_served(self) -> None:
        from recoverage import ops

        assert sorted(_contract()["ops"]) == sorted(ops.OPS)

    @pytest.mark.parametrize("name", sorted(_CONTRACT["ops"]))
    def test_request_fields_follow_the_contract(self, name: str) -> None:
        from dataclasses import fields, is_dataclass

        from recoverage import ops

        request = _contract()["ops"][name]["request"]
        request_model = ops.OPS[name].request
        assert is_dataclass(request_model)
        accepted = {spec.name for spec in fields(request_model)}
        assert set(request["properties"]) == accepted
        assert _required(ops.OPS[name].request) == set(request["required"])
        if "files" in request["properties"]:
            item = request["properties"]["files"]["items"]
            assert {spec.name for spec in fields(ops.RetainedFile)} == set(item["properties"])
            assert _required(ops.RetainedFile) == set(item["required"])

    def test_a_request_up_to_the_contract_bound_is_read(self, project: Path) -> None:
        bound = _contract()["max_request_bytes"]
        body = json.dumps(_gate(project))
        padded = body[:-1] + " " * (bound - len(body)) + "}"
        assert len(padded.encode()) == bound
        assert _reply(padded)["passed"] is True
        refusal = _refusal(padded[:-1] + " }")
        assert (refusal["status"], refusal["code"]) == (413, "invalid-request")

    def test_gate_and_export_replies_follow_the_contract(self, project: Path) -> None:
        responses = {name: op["response"] for name, op in _contract()["ops"].items()}
        for request in (_gate(project), _gate(project, min_coverage=100, section=".text")):
            reply = _reply(request)
            assert _schema_errors(reply, responses["recoverage.coverage_gate"]) == []
        for output_format in ("json", "csv", "md"):
            op = "recoverage.coverage_export"
            reply = _reply(_export(project, output_format), op=op)
            assert _schema_errors(reply, responses[op]) == []


class TestUnmeasurableFiguresAreCountedNotRaised:
    """The guards around a counted figure refuse, never raise.

    ``status_bucket`` accepts a non-int status as ``0xx``, but ``finish``
    still compared ``status >= 500`` itself: ``finish("/x", "500", 1.0)``
    raised ``TypeError`` on the request path being counted, and
    ``finish("/x", inf, 1.0)`` filed ``errors: 1`` beside a ``0xx`` bucket,
    so ``error_rate`` and ``by_status`` stopped reconciling. ``finite_duration``
    raised ``OverflowError``/``TypeError`` on a huge-int or non-number
    duration (a patched clock seam) instead of filing it as invalid.
    """

    def test_a_non_int_status_is_counted_in_0xx_without_an_error(self) -> None:
        import math

        from recoverage.metrics import RequestStats

        for status in ("500", None, math.inf, math.nan):
            stats = RequestStats()
            stats.finish("/x", status, 1.0)  # ty: ignore[invalid-argument-type]
            snap = stats.snapshot()
            assert snap["by_status"] == {"0xx": 1}
            assert snap["errors"] == 0
            assert snap["by_route"]["/x"]["errors"] == 0

    def test_reclassify_to_a_non_int_status_moves_no_error(self) -> None:
        import math

        from recoverage.metrics import RequestStats

        stats = RequestStats()
        stats.start()
        stats.finish("/x", 200, 1.0)
        stats.reclassify("/x", 200, math.inf)  # ty: ignore[invalid-argument-type]
        snap = stats.snapshot()
        assert snap["errors"] == 0
        assert snap["by_status"] == {"0xx": 1}

    def test_an_unmeasurable_duration_is_invalid_not_raised(self) -> None:
        from recoverage.metrics import RegenStats, RequestStats, regen_log_fields

        for duration in (10**400, "5", None):
            stats = RequestStats()
            stats.finish("/x", 200, duration)  # ty: ignore[invalid-argument-type]
            snap = stats.snapshot()
            assert snap["invalid_durations"] == 1
            assert snap["mean_ms"] is None
            assert snap["max_ms"] is None
            regen = RegenStats()
            regen.finish(True, duration)  # ty: ignore[invalid-argument-type]
            assert regen.snapshot()["last_duration_ms"] is None
            fields = regen_log_fields("ok", duration)["log_fields"]  # ty: ignore[invalid-argument-type]
            assert "duration_s" not in fields

    def test_a_huge_int_bound_and_clock_read_clamp_or_refuse(self) -> None:
        from recoverage import backup

        assert backup._epoch_plus(10**400).year == 9999
        assert backup._epoch_plus(-(10**400)).year == 1
        with pytest.raises(backup.BackupError, match="invalid --max-age-hours"):
            backup.check_backup_freshness(
                Path("/nonexistent-backup-dir"),
                max_age_hours=10**400,
            )
        with pytest.raises(backup.BackupError, match="invalid --max-age-hours"):
            backup.check_backup_freshness(Path("/nonexistent-backup-dir"), max_age_hours=True)


class TestVerifyBackupLocking:
    """A public verify cannot read an archive a concurrent prune is unlinking.

    ``verify_backup`` used to run unlocked while every sweep held the
    archive-directory lock, so a prune unlinking mid-read failed a healthy
    archive as corrupt. The verify now queues behind the lock holder and
    only then opens the path.
    """

    def test_verify_waits_for_the_archive_lock(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import threading

        from recoverage import backup

        db = build_synthetic_coverage(tmp_path / "db").parent
        arch_dir = tmp_path / "arch"
        arch_dir.mkdir()
        archive = backup.write_backup(db, arch_dir).path

        entered = threading.Event()
        real_verify_archive = backup._verify_archive

        def observing(path: Path) -> tuple[Any, Any]:
            entered.set()
            return real_verify_archive(path)

        monkeypatch.setattr(backup, "_verify_archive", observing)
        outcome: list[object] = []

        def verify() -> None:
            try:
                outcome.append(backup.verify_backup(archive))
            except BaseException as exc:  # asserted below, in this thread
                outcome.append(exc)

        thread = threading.Thread(target=verify, daemon=True)
        try:
            with backup._archive_dir_lock(arch_dir):
                thread.start()
                # Bounded negative: the verifier must still be queued on the
                # flock, not inside the archive read, while the lock is held.
                assert not entered.wait(timeout=2), "verify read under a prune's lock"
                archive.unlink()
        finally:
            # Joined even when the queued assertion fails: a non-daemon
            # worker left queued on the flock would outlive this test and
            # write into the next test's monkeypatched module.
            thread.join(timeout=10)
        assert not thread.is_alive()
        assert entered.is_set(), "verify never ran after the lock released"
        assert len(outcome) == 1 and isinstance(outcome[0], backup.BackupError)
        assert "not a readable backup" in str(outcome[0])


class TestNewestArchiveAgeLocking:
    """``newest_archive_age_hours`` cannot list under a concurrent prune.

    The age probe used to list unlocked while ``check_backup_freshness``
    and ``verify_all_backups`` held the archive-directory lock for their
    listings, so a prune unlinking the newest archive between the listing
    and the age read made a healthy directory read torn.  The probe now
    queues behind the lock holder, as the verify above does.
    """

    def test_newest_age_waits_for_the_archive_lock(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import threading

        from recoverage import backup

        db = build_synthetic_coverage(tmp_path / "db").parent
        arch_dir = tmp_path / "arch"
        arch_dir.mkdir()
        archive = backup.write_backup(db, arch_dir).path

        entered = threading.Event()
        real_newest = backup._newest_stamped_archive

        def observing(directory: Path) -> Path | None:
            entered.set()
            return real_newest(directory)

        monkeypatch.setattr(backup, "_newest_stamped_archive", observing)
        outcome: list[object] = []

        def age() -> None:
            try:
                outcome.append(backup.newest_archive_age_hours(arch_dir))
            except BaseException as exc:  # asserted below, in this thread
                outcome.append(exc)

        thread = threading.Thread(target=age, daemon=True)
        try:
            with backup._archive_dir_lock(arch_dir):
                thread.start()
                # Bounded negative: the probe must still be queued on the
                # flock, not inside the listing, while the lock is held.
                assert not entered.wait(timeout=2), "age probe listed under a prune's lock"
                archive.unlink()
        finally:
            thread.join(timeout=10)
        assert not thread.is_alive()
        assert entered.is_set(), "age probe never ran after the lock released"
        assert outcome == [None]


class TestTwoDirectoryLockOrder:
    """Backup and restore take both directories' flocks in one order.

    ``write_backup`` held the coverage lock, then the archive lock, while
    ``restore_backup`` held the destination lock, then the archive lock.
    Two processes running opposite operations on swapped directory pairs
    (backup ``X -> Y`` against restore of an ``X`` archive into ``Y``)
    deadlocked on blocking ``LOCK_EX``: each held its first lock and waited
    forever for the second, and ``_BACKUP_LOCK`` serializes only threads
    of one process.  Both now acquire through ``_backup_file_locks``, which
    orders by resolved path, so the pair always takes the lesser first.
    """

    def test_swapped_pairs_acquire_in_the_same_order(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import contextlib
        import shutil

        from recoverage import backup

        x_dir = build_synthetic_coverage(tmp_path / "x").parent
        y_dir = tmp_path / "y"
        y_dir.mkdir()
        build_synthetic_coverage(y_dir)
        archive_in_x = backup.write_backup(x_dir, x_dir.parent / "seed.tar").path
        shutil.copy(archive_in_x, x_dir / "a.tar")

        taken: list[str] = []
        real_lock = backup._backup_file_lock

        @contextlib.contextmanager
        def spying(directory: Path, *, read_only_ok: bool = False) -> Any:
            taken.append(str(directory.resolve()))
            with real_lock(directory, read_only_ok=read_only_ok):
                yield

        monkeypatch.setattr(backup, "_backup_file_lock", spying)
        # Backup pairing (X coverage, Y archive dir), then the swapped
        # restore pairing (Y destination, X archive dir): opposite orders
        # before the canonical ordering, one order after it.
        backup.write_backup(x_dir, y_dir / "out.tar")
        write_order = taken[:2]
        taken.clear()
        backup.restore_backup(x_dir / "a.tar", y_dir, force=True)
        restore_order = taken[:2]
        assert write_order[0] == restore_order[0]
        assert sorted(write_order) == write_order

    def test_write_backup_and_verify_sweep_do_not_deadlock(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The archive thread lock is innermost, never taken before a flock.

        write_backup holds both directories flocks for the whole write and
        takes the archive-directory lock inside; verify_all_backups takes
        that same lock standalone. With the thread lock acquired first, a
        verifier queued behind a writer held the thread lock and waited on
        the writers flock while the writer waited on the thread lock: a
        same-process deadlock neither timeout reaches. The writer is held
        inside its member read (flocks held, thread lock not yet taken)
        while the verifier starts, so the verifier queues first.
        """
        import threading

        from recoverage import backup

        db = build_synthetic_coverage(tmp_path / "db").parent
        arch_dir = tmp_path / "arch"
        arch_dir.mkdir()
        backup.write_backup(db, arch_dir)

        entered, release = threading.Event(), threading.Event()
        real_members = backup._members

        def slow_members(directory: Path) -> Any:
            members = real_members(directory)
            entered.set()
            release.wait(timeout=30)
            return members

        monkeypatch.setattr(backup, "_members", slow_members)
        outcomes: dict[str, object] = {}

        def run(label: str, fn: Any) -> None:
            try:
                outcomes[label] = fn()
            except BaseException as exc:
                outcomes[label] = exc

        writer = threading.Thread(
            target=run,
            args=("write", lambda: backup.write_backup(db, arch_dir)),
            name="writer",
            daemon=True,
        )
        verifier = threading.Thread(
            target=run,
            args=("verify", lambda: backup.verify_all_backups(arch_dir)),
            name="verifier",
            daemon=True,
        )
        writer.start()
        assert entered.wait(timeout=10), "writer never reached its member read"
        verifier.start()
        release.set()
        writer.join(timeout=15)
        verifier.join(timeout=15)
        assert not writer.is_alive(), "write_backup deadlocked against the verify sweep"
        assert not verifier.is_alive(), "verify sweep deadlocked against write_backup"
        assert not isinstance(outcomes["write"], BaseException), outcomes["write"]
        assert not isinstance(outcomes["verify"], BaseException), outcomes["verify"]

    def test_nested_archive_locks_for_opposite_directory_pairs_do_not_deadlock(
        self, tmp_path: Path
    ) -> None:
        """Two threads nesting opposite archive-directory pairs cannot deadlock.

        Each thread holds its first directory's lock and then takes the
        other directory's.  Flock-first alone deadlocks there: each holds
        its first flock (and, past it, the one global thread lock) and
        waits for the other's flock, forever.  ``_archive_dir_lock`` now
        takes ``_BACKUP_LOCK`` (an RLock) outside every other lock, so the
        second thread queues on it before holding any flock and the first
        thread's nesting completes.  The rendezvous is by events, not
        timing: both threads are released together to race for the outer
        lock with opposite nestings queued behind it.
        """
        import threading

        from recoverage import backup

        first_dir = tmp_path / "first"
        second_dir = tmp_path / "second"
        first_dir.mkdir()
        second_dir.mkdir()
        db = build_synthetic_coverage(tmp_path / "db").parent
        backup.write_backup(db, first_dir)
        backup.write_backup(db, second_dir)

        first_in, second_in = threading.Event(), threading.Event()
        outcomes: dict[str, object] = {}

        def run(
            label: str,
            held: Path,
            nested: Path,
            mine: threading.Event,
            other: threading.Event,
        ) -> None:
            try:
                # Signal before acquiring: after the fix the second thread
                # queues on ``_BACKUP_LOCK`` and never enters its first
                # hold while the first thread holds it, so signalling from
                # inside the hold would rendezvous forever.  Signalling
                # here still puts both threads racing for the outer lock
                # with opposite nestings queued behind it.
                mine.set()
                assert other.wait(timeout=30), "rendezvous partner never started"
                with backup._archive_dir_lock(held), backup._archive_dir_lock(nested):
                    outcomes[label] = True
            except BaseException as exc:  # asserted below, in this thread
                outcomes[label] = exc

        threads = [
            threading.Thread(
                target=run,
                args=("a-then-b", first_dir, second_dir, first_in, second_in),
                name="a-then-b",
                daemon=True,
            ),
            threading.Thread(
                target=run,
                args=("b-then-a", second_dir, first_dir, second_in, first_in),
                name="b-then-a",
                daemon=True,
            ),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
        for thread in threads:
            assert not thread.is_alive(), f"{thread.name} deadlocked on nested archive locks"
        assert outcomes == {"a-then-b": True, "b-then-a": True}, outcomes


class TestUnencodableRequestText:
    """A lone-surrogate JSON escape is a bad request (400), not a 500.

    ``"\\ud800"`` decodes in Python's ``json`` to a lone high surrogate:
    no strict-JSON peer can send one (Go replaces it with U+FFFD), and
    ``Path.resolve()`` raises ``UnicodeEncodeError`` on it — which
    reached the generic ``except Exception`` arm and answered 500
    engine-error for malformed input.  The decoder refuses it as the
    400 every sibling refusal answers, in typed fields and in the
    passthrough payload alike.  The ``surrogateescape`` range
    U+DC80..U+DCFF is not refused: it is a legal filename byte spelled
    as text, and the request must reach the ordinary path handling
    (which then refuses on its own terms), not the text refusal.
    """

    def test_lone_surrogate_in_a_typed_field_is_a_400(self) -> None:
        body = _refusal(
            # "\\ud800" is the JSON escape; json.dumps of the decoded
            # lone surrogate emits the same escape, as a peer's encoder
            # that passes surrogates through would.
            '{"project_dir": "/tmp/\\ud800proj", "sha256": "' + SHA256 + '", "min_coverage": 0}'
        )
        assert "encodable" in body["detail"]

    def test_lone_surrogate_in_the_passthrough_payload_is_a_400(self) -> None:
        # coverage_input is the passthrough field: its nested strings
        # reach the rebrew staging digest, never _decode's typed arms.
        body = _refusal(
            '{"project_dir": "/tmp/x", "sha256": "' + SHA256 + '", '
            '"coverage_input": {"name": "a\\udfffb"}}',
            op="recoverage.coverage_map",
        )
        assert "encodable" in body["detail"]

    def test_surrogateescape_spelling_reaches_path_handling(self) -> None:
        # U+DCFF is byte 0xFF on an ext4 filesystem, spelled as text by
        # the dashboard's own fsdecode; refused (if at all) for the
        # path's sake, never for the text's.
        body = _refusal(
            '{"project_dir": "/tmp/GAME\\udcffproj", "sha256": "' + SHA256 + '", "min_coverage": 0}'
        )
        assert "encodable" not in body["detail"]
