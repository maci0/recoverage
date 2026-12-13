"""clispec 0.3 for the recoverage CLI. Drives the real entry point."""

from __future__ import annotations

import json
import os
from json import JSONDecodeError
from pathlib import Path

import pytest
from typer.testing import CliRunner

from recoverage import __version__
from recoverage.cli import app

runner = CliRunner()

_EFFECTS = {"read_only", "idempotent", "non_idempotent"}

# Captured at import, before conftest's autouse fixture drops every
# RECOVERAGE_* variable: reading it in the test body always saw None, so
# the fail arm below never fired and the skip passed silently on the
# case-insensitive runner this case exists for. Same capture shape as
# `conftest._REQUIRE_BUN`.
_REQUIRE_CASE_SENSITIVE_FS = os.environ.get("RECOVERAGE_REQUIRE_CASE_SENSITIVE_FS") == "1"


def _gate_demands_case_sensitive_fs(require_case: bool, require_bun: bool) -> bool:
    """Whether a gate-demanding run must refuse the case-insensitive skip.

    The gate runs set the dedicated flag directly: `make test`/`test-one`
    and the CI test job arm their verdicts with
    RECOVERAGE_REQUIRE_CASE_SENSITIVE_FS=1 (pinned at
    tests/test_supply_chain.py) alongside RECOVERAGE_REQUIRE_BUN=1, so
    this case is demanded there by name. The widening below keeps a
    gate leg armed only by RECOVERAGE_REQUIRE_BUN=1 demanding it too:
    a case-insensitive gate leg (Windows CI) whose case-sensitive temp
    step failed must fail loudly instead of passing on zero targets,
    while a plain clone without the gate env still skips and collects.
    """
    return require_case or require_bun


_GATE_DEMANDS_CASE_SENSITIVE_FS = _gate_demands_case_sensitive_fs(
    _REQUIRE_CASE_SENSITIVE_FS,
    os.environ.get("RECOVERAGE_REQUIRE_BUN") == "1",
)


def test_schema_is_json_without_config(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RECOVERAGE_TOKEN", "")
    monkeypatch.delenv("RECOVERAGE_SNAPSHOTS", raising=False)
    result = runner.invoke(app, ["schema"], env={})
    assert result.exit_code == 0, result.output
    document = json.loads(result.stdout)
    assert document["clispec"] == "0.3"
    assert document["name"] == "recoverage"
    assert document["version"] == __version__
    assert document["output"] == {"tty": "text", "piped": "text"}
    assert document["commands"]
    assert document["errors"]
    names = {arg["name"] for arg in document["global_args"]}
    assert "--output" in names
    assert "--json" in names
    assert {command["effects"] for command in document["commands"]} <= _EFFECTS
    by_name = {command["name"]: command for command in document["commands"]}
    assert by_name["backup"]["effects"] == "idempotent"
    assert by_name["restore"]["effects"] == "idempotent"
    assert by_name["regen"]["effects"] == "idempotent"
    assert "No idempotency key is accepted" not in by_name["regen"]["description"]
    # The shared idempotent note describes backup-shaped retries (stamped
    # names, restored destinations); `regen` has neither, so its
    # description must not inherit another command's retry story.
    assert "stamped name" not in by_name["regen"]["description"]
    assert "writes no coverage" in by_name["regen"]["description"]
    assert "stamped name" in by_name["backup"]["description"]
    assert by_name["serve"]["effects"] == "non_idempotent"
    help_result = runner.invoke(app, ["--help"])
    assert help_result.exit_code == 0
    assert "schema" in help_result.stdout


def test_schema_declares_the_ops_exit_code_exception() -> None:
    """The ops refusals exit 2 on stdout; the schema says so where a reader looks.

    The top-level map files every failure under exit 1, which is true for
    the dashboard commands and false for the backend wire contract. A
    consumer that trusted the map alone would misread an ops refusal as a
    usage error.
    """
    result = runner.invoke(app, ["schema", "ops"])
    assert result.exit_code == 0, result.output
    document = json.loads(result.stdout)
    by_name = {command["name"]: command for command in document["commands"]}
    assert "exits 2" in by_name["ops call"]["description"]
    assert "exits 2" in by_name["ops serve"]["description"]
    failure = next(error for error in document["errors"] if error["kind"] == "failure")
    assert "wire contract" in failure["description"]
    usage = next(error for error in document["errors"] if error["kind"] == "usage")
    unreadable = next(error for error in document["errors"] if error["kind"] == "unreadable")
    assert usage["exit_code"] == unreadable["exit_code"] == 2
    assert "read" in unreadable["description"]


def test_schema_open_description_names_opens_retry() -> None:
    """`open`'s idempotent note must describe opening, not restoring.

    The shared idempotent note names stamped archives and restored
    destinations (``backup``/``restore``), which ``open`` has neither of:
    its schema description claimed a retry was "verified against what the
    first run left". ``open`` passes its own note now.
    """
    result = runner.invoke(app, ["schema", "open"])
    assert result.exit_code == 0, result.output
    document = json.loads(result.stdout)
    description = document["commands"][0]["description"]
    assert document["commands"][0]["name"] == "open"
    assert "already-restored" not in description
    assert "stamped name" not in description


def test_schema_ops_call_declares_its_startup_envelope() -> None:
    """`ops call` startup refusals carry the envelope under -o json; say so.

    The description declared only the stdout wire refusal, so a consumer
    reading the schema believed every -o json refusal of this command
    arrived as the wire document -- while a bad --workspace answered
    prose on stderr.
    """
    result = runner.invoke(app, ["schema", "ops", "call"])
    assert result.exit_code == 0, result.output
    document = json.loads(result.stdout)
    by_name = {command["name"]: command for command in document["commands"]}
    assert "startup refusal" in by_name["ops call"]["description"]
    assert "-o json" in by_name["ops call"]["description"]


def test_schema_filters_to_one_command() -> None:
    result = runner.invoke(app, ["schema", "stats"])
    assert result.exit_code == 0, result.output
    document = json.loads(result.stdout)
    assert [command["name"] for command in document["commands"]] == ["stats"]
    assert document["commands"][0]["cardinality"] == "bounded"
    fields = {field["name"] for field in document["commands"][0]["output_fields"]}
    assert fields == {"items", "total"}


def test_stats_json_is_an_items_envelope(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from coverage_fixture import write_coverage

    directory = tmp_path / "db"
    write_coverage(directory, "GAME", {".text": {"va": 0x1000, "size": 16, "cells": []}})
    monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))
    monkeypatch.chdir(tmp_path)
    result = runner.invoke(app, ["-o", "json", "stats"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["total"] == 1
    assert payload["items"][0]["target"] == "GAME"
    assert isinstance(payload["items"][0]["sections"], dict)


def test_text_stats_is_not_json(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from coverage_fixture import write_coverage

    directory = tmp_path / "db"
    write_coverage(directory, "GAME", {".text": {"va": 0x1000, "size": 16, "cells": []}})
    monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))
    monkeypatch.chdir(tmp_path)
    result = runner.invoke(app, ["-o", "text", "stats", "--json"])
    assert result.exit_code == 0, result.output
    # ``-o text`` wins over ``--json``: the text table for GAME is rendered.
    # Not-JSON alone would also pass on empty or garbage output, so the
    # named target must appear in the text the command actually printed.
    assert "GAME" in result.stdout, result.stdout
    assert "Functions:" in result.stdout, result.stdout
    with pytest.raises(JSONDecodeError):
        json.loads(result.stdout)


def test_json_failure_envelope_is_the_last_stderr_line(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(tmp_path / "missing"))
    monkeypatch.chdir(tmp_path)
    result = runner.invoke(app, ["-o", "json", "stats"])
    assert result.exit_code == 1
    assert result.stdout == ""
    line = [item for item in result.stderr.splitlines() if item.strip()][-1]
    body = json.loads(line)
    assert body["error"]["kind"] == "failure"
    assert "coverage not found" in body["error"]["message"]
    assert "hint" in body["error"]


@pytest.mark.parametrize("corrupt", [False, True])
def test_cli_preserves_exact_target_identity(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, corrupt: bool
) -> None:
    from coverage_fixture import write_coverage

    directory = tmp_path / "exports"
    write_coverage(directory, "Game", {})
    lower = directory / "coverage-game.toml"
    if lower.exists():
        # A case-insensitive filesystem cannot hold both spellings, so the
        # two-target case never runs there. Skipping silently reads as
        # covered on a runner whose verdict gates merges (Windows CI),
        # which is exactly the host this case exists for: make the skip
        # loud here and in CI by failing when the gate demands it, the
        # same shape as `conftest.skip_or_fail_without_bun`.
        if _GATE_DEMANDS_CASE_SENSITIVE_FS:
            pytest.fail(
                "filesystem does not distinguish target case; "
                "run on a case-sensitive filesystem or unset "
                "RECOVERAGE_REQUIRE_CASE_SENSITIVE_FS"
            )
        pytest.skip("filesystem does not distinguish target case")
    write_coverage(directory, "game", {})
    if corrupt:
        lower.write_text("broken = [", encoding="utf-8")
    monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))
    monkeypatch.chdir(tmp_path)
    for target in ("Game", "game"):
        result = runner.invoke(app, ["stats", "--target", target, "--json"])
        if corrupt and target == "game":
            assert result.exit_code == 2
        else:
            assert result.exit_code == 0, result.output
            assert json.loads(result.stdout)["items"][0]["target"] == target


def test_gate_demanding_env_arms_the_case_sensitive_fail_arm() -> None:
    """Planted-fault proof for the case-sensitive skip above.

    The fail arm is the only thing stopping a case-insensitive gate leg
    from passing on zero cases. Arming it on the dedicated flag alone
    (set by no gate run) is exactly the silent skip this guards: with
    neither signal the verdict must stay disarmed for a plain clone,
    and with either signal captured it must arm.
    """
    for require_case, require_bun, want in (
        (False, False, False),
        (True, False, True),
        (False, True, True),
        (True, True, True),
    ):
        got = _gate_demands_case_sensitive_fs(require_case, require_bun)
        assert got is want, (require_case, require_bun, got, want)
    # The shipped capture, taken at import before conftest strips the
    # env, must arm under the env every gate run sets and stay disarmed
    # without it. A fresh interpreter per env settles which capture the
    # module actually took; a tautology over the helper cannot.
    import subprocess
    import sys

    probe = "import tests.test_clispec as m; print(m._GATE_DEMANDS_CASE_SENSITIVE_FS)"
    for gate_env, want in (({}, "False\n"), ({"RECOVERAGE_REQUIRE_BUN": "1"}, "True\n")):
        env = {k: v for k, v in os.environ.items() if not k.startswith("RECOVERAGE_")}
        env.update(gate_env)
        proc = subprocess.run(
            [sys.executable, "-c", probe],
            capture_output=True,
            text=True,
            env=env,
            timeout=120,
            check=False,
        )
        assert proc.stdout == want, (gate_env, proc.stdout, proc.stderr)


def test_partial_cells_do_not_pass_a_complete_coverage_gate(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from coverage_fixture import cell, write_coverage

    directory = tmp_path / "exports"
    write_coverage(
        directory,
        "GAME",
        {".text": {"va": 0x1000, "size": 1000, "cells": [cell(0, 100, "exact")]}},
    )
    monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))
    monkeypatch.chdir(tmp_path)
    stats = runner.invoke(app, ["stats", "--json"])
    assert stats.exit_code == 0, stats.output
    data = json.loads(stats.stdout)["items"][0]
    assert data["summary"]["coveragePercent"] == 10.0
    assert data["sections"][".text"]["coverage_pct"] == 10.0
    assert data["sections"][".text"]["total_bytes"] == 1000
    gate = runner.invoke(app, ["check", "--min-coverage", "100", "--json"])
    assert gate.exit_code == 1, gate.output
    assert json.loads(gate.stdout)["results"][0]["coverage_pct"] == 10.0
