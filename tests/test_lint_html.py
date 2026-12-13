"""Failure modes and required diagnostics of the HTML/CSS gate."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

REPO_ROOT = next(p for p in Path(__file__).resolve().parents if (p / "pyproject.toml").is_file())

sys.path.insert(0, str(REPO_ROOT / "tools"))
import lint_html  # noqa: E402


def test_missing_biome_names_the_install(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    monkeypatch.setattr(lint_html, "BIOME", tmp_path / "absent")
    assert lint_html.main() == 3
    assert "bun install" in capsys.readouterr().out


def stub_run(monkeypatch: pytest.MonkeyPatch, run: Any) -> None:
    @contextmanager
    def spawn(cmd: list[str], **kwargs: Any):
        assert "BIOME_BINARY" not in kwargs["env"]
        assert kwargs["start_new_session"] == (os.name == "posix")
        process = SimpleNamespace(pid=123, kill=lambda: None)

        def communicate(timeout: float | None = None) -> tuple[bytes, bytes]:
            if timeout is None:
                return b"", b""
            result = run(cmd, timeout=timeout, capture_output=kwargs["stdout"] is not None)
            process.returncode = result.returncode
            return result.stdout, result.stderr

        process.communicate = communicate
        yield process

    monkeypatch.setenv("BIOME_BINARY", "/unexpected/biome")
    monkeypatch.setattr(
        lint_html,
        "subprocess",
        SimpleNamespace(
            Popen=spawn, PIPE=subprocess.PIPE, TimeoutExpired=subprocess.TimeoutExpired
        ),
    )


@pytest.mark.parametrize("timeout", [False, True])
def test_runner_unavailable(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], timeout: bool
) -> None:
    def refuse(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        if timeout:
            raise subprocess.TimeoutExpired(cmd, kwargs["timeout"])
        raise OSError("Exec format error")

    killed: list[tuple[int, int]] = []
    monkeypatch.setattr(os, "killpg", lambda pid, sig: killed.append((pid, sig)), raising=False)
    stub_run(monkeypatch, refuse)
    assert lint_html.run_biome([REPO_ROOT / "package.json"]) == 3
    assert ("timed out" if timeout else "could not run Biome") in capsys.readouterr().err
    if timeout and os.name == "posix":
        assert killed == [(123, signal.SIGKILL)]


@pytest.mark.parametrize("code", [0, 1])
def test_runner_passes_through_verdict_with_a_bounded_pinned_command(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, code: int
) -> None:
    page = tmp_path / "potato.html"

    def record(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        assert cmd == [
            "node",
            str(lint_html.BIOME),
            "lint",
            "--error-on-warnings",
            "--config-path",
            str(REPO_ROOT / "biome.json"),
            "--skip=a11y/noAccessKey",
            "--skip=a11y/useAnchorContent",
            str(page),
        ]
        assert kwargs["timeout"] == lint_html.BIOME_TIMEOUT_SECONDS > 0
        return subprocess.CompletedProcess(cmd, code)

    stub_run(monkeypatch, record)
    assert lint_html.run_biome([page], potato=True) == code


@pytest.mark.parametrize(
    ("code", "category", "path", "outcome"),
    [
        (1, "parse", "canary.html", 0),
        (1, "configuration", "canary.html", 1),
        (1, "parse", "wrong.html", 1),
        (0, "parse", "canary.html", 1),
        (2, "parse", "canary.html", 3),
    ],
)
def test_canary_requires_its_own_diagnostic(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    code: int,
    category: str,
    path: str,
    outcome: int,
) -> None:
    def record(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        assert "--reporter=json" in cmd
        assert kwargs["capture_output"]
        output = json.dumps({"diagnostics": [{"category": category, "location": {"path": path}}]})
        return subprocess.CompletedProcess(cmd, code, output.encode(), b"")

    stub_run(monkeypatch, record)
    assert lint_html.run_biome([tmp_path / "canary.html"], expected="parse") == outcome


@pytest.mark.parametrize("arm", ["style", "index", "spa-html", "spa-css"])
@pytest.mark.parametrize("failure", [1, lint_html.RUNNER_UNAVAILABLE])
def test_canary_failure_stops_the_gate(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, arm: str, failure: int
) -> None:
    def check(paths: list[Path], *, expected: str) -> int:
        assert len(paths) == 1
        path = paths[0]
        document = path.read_text(encoding="utf-8")
        if expected == lint_html.CSS_DIAGNOSTIC:
            assert lint_html.CSS_CANARY in document
            if path.name == "canary-spa-css.html":
                assert f"<style>{lint_html.CSS_CANARY}</style>" in document
        else:
            assert expected == "parse"
            assert document.endswith(lint_html.HTML_CANARY)
        return failure if path.stem == f"canary-{arm}" else 0

    monkeypatch.setattr(lint_html, "run_biome", check)
    if arm in ("style", "index"):
        assert lint_html.lint_static_assets(tmp_path) == failure
    else:
        spa = tmp_path / "spa.html"
        spa.write_text("<html><head></head><body></body></html>", encoding="utf-8")
        assert lint_html.lint_served_canary(tmp_path, spa) == failure


def test_document_checks_and_potato_link_names(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    page = tmp_path / "potato.html"
    page.write_text(
        '<html lang="en"><head><title> </title></head><body>'
        '<a id="dup" href="/"></a><a id="dup" href="/potato" aria-label="Grid"></a>'
        "</body></html>",
        encoding="utf-8",
    )
    assert lint_html.check_documents([page], potato=True) == 1
    output = capsys.readouterr().err
    for finding in (
        "missing HTML doctype",
        "missing document title",
        "duplicate id",
        "unnamed link",
    ):
        assert finding in output
    assert output.count("unnamed link") == 1


def test_canaries_are_written_with_lf_not_the_platform_linesep(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    seen: list[Path] = []

    def capture(paths: list[Path], **kwargs: Any) -> int:
        seen.extend(paths)
        return 0

    monkeypatch.setattr(lint_html, "run_biome", capture)
    assert lint_html.lint_static_assets(tmp_path) == 0
    for path in seen:
        assert b"\r" not in path.read_bytes(), path
    spa = tmp_path / "spa.html"
    spa.write_bytes(b"<html><head></head><body></body></html>")
    seen.clear()
    assert lint_html.lint_served_canary(tmp_path, spa) == 0
    for path in seen:
        assert b"\r" not in path.read_bytes(), path
