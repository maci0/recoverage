"""Start-up failure of the HTML/CSS gate.

``tools/lint_html.py`` runs the Nu Html Checker by launching ``java``.  Two
inputs decide whether that can happen at all, and neither of them is a finding:
a checkout with no ``bun install`` and a host with no JRE.  The gate has to name
which one is missing and return a status of its own, because a validator that
never ran and a document it rejected are different answers, and a CI log that
renders them the same is a gate nobody can triage.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = next(p for p in Path(__file__).resolve().parents if (p / "pyproject.toml").is_file())

sys.path.insert(0, str(REPO_ROOT / "tools"))
import lint_html  # noqa: E402


class _Completed:
    """What ``subprocess.run`` hands back: an exit status and nothing else."""

    def __init__(self, code: int) -> None:
        self.returncode = code


@pytest.fixture
def no_java(monkeypatch: Any) -> None:
    # Rebind on the module under test, never on `lint_html.shutil` itself:
    # that attribute IS the process-wide `shutil` module, so patching its
    # `which` leaked this no-java arm into every concurrent or subsequent
    # caller of `shutil.which` in the process (another test thread, a plugin)
    # until monkeypatch teardown restored it.
    monkeypatch.setattr(
        lint_html, "shutil", type("Shutil", (), {"which": staticmethod(lambda _name: None)})
    )


def test_a_missing_jar_names_the_install_that_produces_it(monkeypatch: Any, capsys: Any) -> None:
    """No vnu.jar: the message names ``bun install``, the command that fetches it."""
    monkeypatch.setattr(lint_html, "VNU_JAR", REPO_ROOT / "node_modules" / "absent" / "vnu.jar")
    rc = lint_html.main()
    assert rc == 2
    assert "bun install" in capsys.readouterr().out


def test_a_missing_jre_is_not_a_finding(monkeypatch: Any, capsys: Any, no_java: None) -> None:
    """No java: the runner's own status, and vnu is never launched."""
    launched = False

    def refuse(*_args: Any, **_kwargs: Any) -> Any:
        nonlocal launched
        launched = True
        raise AssertionError("vnu was launched with no java on PATH")

    monkeypatch.setattr(lint_html, "VNU_JAR", REPO_ROOT / "package.json")
    # Rebind `subprocess` on the module under test instead of patching the
    # shared stdlib module object: `lint_html.subprocess` IS the process-wide
    # `subprocess` module, so its `run` leaked into every other caller (and
    # thread) until teardown.
    monkeypatch.setattr(
        lint_html,
        "subprocess",
        type(
            "Subprocess",
            (),
            {"run": staticmethod(refuse), "TimeoutExpired": subprocess.TimeoutExpired},
        ),
    )
    assert lint_html.main() == lint_html.RUNNER_UNAVAILABLE
    assert "java" in capsys.readouterr().out
    assert not launched


def test_a_checker_that_will_not_start_returns_the_same_status(
    monkeypatch: Any, capsys: Any
) -> None:
    """A refused exec is not a rejected document.

    ``subprocess.run`` raises ``OSError`` when the exec itself fails, which left
    the run ending in a traceback and a status no reader could tell from a
    finding. It reports the same status as an absent JRE instead: both mean
    nothing was validated, and only vnu's own codes mean the document is wrong.
    """

    def refuse(*_args: Any, **_kwargs: Any) -> Any:
        raise OSError("Exec format error")

    monkeypatch.setattr(
        lint_html,
        "subprocess",
        type(
            "Subprocess",
            (),
            {"run": staticmethod(refuse), "TimeoutExpired": subprocess.TimeoutExpired},
        ),
    )
    assert lint_html.run_vnu([], [REPO_ROOT / "package.json"]) == lint_html.RUNNER_UNAVAILABLE
    assert "could not run vnu" in capsys.readouterr().err


def test_a_checker_that_never_finishes_is_the_same_unavailable_status(
    monkeypatch: Any, capsys: Any
) -> None:
    """A wedged JVM validates nothing, and must not hold the job until CI kills it.

    Unbounded, ``run_vnu`` waited on a JVM that never answers, so the gate hung
    until the job timeout with nothing naming the command that hung.  The
    timeout is the fix and this is the property it has to keep: the pass is
    killed, and the status is ``RUNNER_UNAVAILABLE`` -- not a finding, because
    nothing was checked, and not 0, which would be a gate that passed without
    having looked at a document.
    """
    seen: list[Any] = []

    def wedge(cmd: list[str], **kwargs: Any) -> _Completed:
        seen.append(kwargs.get("timeout"))
        raise subprocess.TimeoutExpired(cmd, kwargs.get("timeout") or 0.0)

    monkeypatch.setattr(
        lint_html,
        "subprocess",
        type(
            "Subprocess",
            (),
            {"run": staticmethod(wedge), "TimeoutExpired": subprocess.TimeoutExpired},
        ),
    )
    assert lint_html.run_vnu([], [REPO_ROOT / "package.json"]) == lint_html.RUNNER_UNAVAILABLE
    assert "nothing was validated" in capsys.readouterr().err
    # The bound has to be the one the module names: a timeout of None, or a
    # value that is not positive, restores the unbounded wait this status
    # exists to report.
    assert seen == [lint_html.VNU_TIMEOUT_SECONDS]
    assert lint_html.VNU_TIMEOUT_SECONDS > 0


def test_every_vnu_launch_is_bounded(monkeypatch: Any) -> None:
    """The bound rides on the call, so no arm of this gate can drop it.

    ``run_vnu`` is the only place the checker is launched and the timeout is an
    argument rather than a wrapper a future arm could bypass, so a second
    launch site written as a bare ``subprocess.run`` would be the unbounded
    wait this test exists to rule out.
    """
    seen: list[Any] = []

    def record(*_args: Any, **kwargs: Any) -> _Completed:
        seen.append(kwargs.get("timeout"))
        return _Completed(0)

    monkeypatch.setattr(
        lint_html,
        "subprocess",
        type(
            "Subprocess",
            (),
            {"run": staticmethod(record), "TimeoutExpired": subprocess.TimeoutExpired},
        ),
    )
    lint_html.run_vnu([], [REPO_ROOT / "package.json"])
    lint_html.run_vnu(["--css"], [REPO_ROOT / "package.json"])
    assert seen == [lint_html.VNU_TIMEOUT_SECONDS] * 2


@pytest.mark.parametrize("code", [0, 1])
def test_a_completed_run_reports_the_checkers_own_status(monkeypatch: Any, code: int) -> None:
    """Both vnu outcomes pass through unchanged, so a clean document still says so."""
    monkeypatch.setattr(
        lint_html,
        "subprocess",
        type(
            "Subprocess",
            (),
            {
                "run": staticmethod(lambda *_a, **_k: _Completed(code)),
                "TimeoutExpired": subprocess.TimeoutExpired,
            },
        ),
    )
    assert lint_html.run_vnu([], [REPO_ROOT / "package.json"]) == code


def test_the_unavailable_status_is_not_a_code_vnu_returns() -> None:
    """vnu reports a finding as 1 and a clean run as 0; this must read as neither.

    The exact value matters beyond distinctness: ``main()`` returns it
    verbatim and the Makefile/CI branch on the process exit code, so a
    change from the documented 3 to any other non-{0,1,2} value would pass
    a mere ``not in`` check while silently breaking that contract. The
    ceiling is the 8-bit exit status a shell exposes (``WEXITSTATUS``
    masks to 0-255), so a value past 255 wraps onto another code — 300
    reads as 44 — and one of 0/1/2 would collide with a verdict.
    """
    assert lint_html.RUNNER_UNAVAILABLE == 3, (
        "RUNNER_UNAVAILABLE changed from 3; the exit-code contract in "
        "tools/lint_html.py and the Makefile targets that branch on it "
        "must be updated in the same change"
    )
    assert lint_html.RUNNER_UNAVAILABLE not in (0, 1, 2)


def test_vnu_is_launched_with_the_pinned_jar(monkeypatch: Any) -> None:
    """The jar is the one bun.lock installs, passed explicitly rather than found."""
    seen: list[list[str]] = []

    def record(cmd: list[str], **_kwargs: Any) -> _Completed:
        seen.append(cmd)
        return _Completed(0)

    monkeypatch.setattr(
        lint_html,
        "subprocess",
        type(
            "Subprocess",
            (),
            {"run": staticmethod(record), "TimeoutExpired": subprocess.TimeoutExpired},
        ),
    )
    lint_html.run_vnu(["--css"], [REPO_ROOT / "package.json"])
    assert seen[0][:3] == ["java", "-jar", str(lint_html.VNU_JAR)]
    assert seen[0][3:] == ["--css", str(REPO_ROOT / "package.json")]


def test_a_checker_that_validates_nothing_fails_the_css_pass(
    monkeypatch: Any, capsys: Any, tmp_path: Path
) -> None:
    """vnu reported nothing at all on an earlier bundle, a planted typo
    included, so a clean exit is not evidence on its own. The canary copy
    carries a declaration vnu must reject; a checker that accepts it fails the
    gate before the real stylesheet is read."""
    calls: list[list[str]] = []

    def accept_everything(args: list[str], paths: list[str | Path]) -> int:
        calls.append([*args, *(str(p) for p in paths)])
        return 0

    monkeypatch.setattr(lint_html, "run_vnu", accept_everything)
    assert lint_html.lint_static_assets(tmp_path) == 1
    assert "validated nothing" in capsys.readouterr().out
    canary = tmp_path / "style-canary.css"
    assert canary.read_text(encoding="utf-8").endswith(lint_html.CSS_CANARY)
    # The canary ran, and the shipped stylesheets were never passed as clean.
    assert any(str(canary) in call for call in calls)
    assert not any(str(lint_html.ASSETS_DIR / "print.css") in call for call in calls)


def test_a_checker_that_validates_no_html_fails_the_html_pass(
    monkeypatch: Any, capsys: Any, tmp_path: Path
) -> None:
    """The HTML pass needs its canary too, not only the CSS one.

    ``lint_static_assets`` runs the CSS canary first, so this stubs that pass
    to reject its canary (proving nothing about HTML) and accepts everything
    else: a checker that validates no HTML at all -- the failure the
    ``HTML_CANARY`` in ``lint_html`` exists to catch -- must fail the gate
    before the shipped shell is passed as clean, exactly as the CSS canary
    does in the test above.
    """
    style_css = lint_html.ASSETS_DIR / "style.css"
    if not style_css.is_file():
        # A missing shipped stylesheet is a broken tree, not a skip: the
        # CSS canary reads it, so this test would otherwise pass without
        # ever running the HTML canary it exists to judge. Fail here
        # rather than letting ``lint_static_assets`` raise FileNotFoundError
        # out of the canary copy below, which names neither the canary
        # nor the gate.
        raise AssertionError(
            f"shipped style.css absent at {style_css}; the HTML canary needs the CSS pass to run"
        )

    calls: list[list[str]] = []

    def accept_except_css_canary(args: list[str], paths: list[str | Path]) -> int:
        call = [*args, *(str(p) for p in paths)]
        calls.append(call)
        if any("style-canary" in part for part in call):
            return 1
        return 0

    monkeypatch.setattr(lint_html, "run_vnu", accept_except_css_canary)
    assert lint_html.lint_static_assets(tmp_path) == 1
    assert "validated nothing" in capsys.readouterr().out
    assert any(any("index-canary" in part for part in call) for call in calls)


@pytest.mark.parametrize("bad_rc", [0, 2, 4])
def test_a_canary_returning_no_findings_fails(
    monkeypatch: Any, capsys: Any, tmp_path: Path, bad_rc: int
) -> None:
    """A canary verdict is findings or refusal, never a pass at any other code.

    ``lint_static_assets`` refuses ``canary_rc != VNU_FINDINGS`` (1) as
    "validated nothing": vnu exits 0 only by accepting the planted error,
    2 is its usage/IO error. The accept-everything canary tests above
    plant only 0, so a mutation that special-cased 2 (or any other code)
    to a pass -- or mapped it to ``RUNNER_UNAVAILABLE`` on the CSS arm
    but not the HTML arm, or vice versa -- passed the suite while a
    broken checker read clean. Each arm is driven with every
    non-findings code; the planted fault is the return value itself.
    """
    findings = lint_html.VNU_FINDINGS

    def stub(args: list[str], paths: list[str | Path]) -> int:
        return bad_rc

    monkeypatch.setattr(lint_html, "run_vnu", stub)
    assert lint_html.lint_static_assets(tmp_path) == 1
    assert "validated nothing" in capsys.readouterr().out

    def html_bad(args: list[str], paths: list[str | Path]) -> int:
        if any("index-canary" in str(p) for p in paths):
            return bad_rc
        return findings if any("style-canary" in str(p) for p in paths) else 0

    monkeypatch.setattr(lint_html, "run_vnu", html_bad)
    assert lint_html.lint_static_assets(tmp_path) == 1
    assert "validated nothing" in capsys.readouterr().out

    monkeypatch.setattr(lint_html, "run_vnu", stub)
    assert lint_html.lint_served_canary(tmp_path) == 1
    assert "validated nothing" in capsys.readouterr().out


@pytest.mark.parametrize("arm", ["css", "html", "served"])
def test_a_canary_that_cannot_start_is_unavailable_not_a_finding(
    monkeypatch: Any, tmp_path: Path, arm: str
) -> None:
    """``RUNNER_UNAVAILABLE`` on a canary is refused as unavailable, not 1.

    Collapsing 3 to the findings verdict would read a missing JRE as a
    document vnu rejected; collapsing it to a pass would read an unrun
    checker as clean. Each arm keeps its own mapping, so a mutation that
    merged them on one arm only is caught here.
    """

    def unavailable(args: list[str], paths: list[str | Path]) -> int:
        return lint_html.RUNNER_UNAVAILABLE

    def css_ok_html_unavailable(args: list[str], paths: list[str | Path]) -> int:
        if any("index-canary" in str(p) for p in paths):
            return lint_html.RUNNER_UNAVAILABLE
        return lint_html.VNU_FINDINGS

    monkeypatch.setattr(lint_html, "run_vnu", unavailable)
    if arm == "css":
        assert lint_html.lint_static_assets(tmp_path) == lint_html.RUNNER_UNAVAILABLE
    elif arm == "html":
        monkeypatch.setattr(lint_html, "run_vnu", css_ok_html_unavailable)
        assert lint_html.lint_static_assets(tmp_path) == lint_html.RUNNER_UNAVAILABLE
    else:
        assert lint_html.lint_served_canary(tmp_path) == lint_html.RUNNER_UNAVAILABLE


def test_a_checker_that_validates_nothing_fails_the_served_canary(
    monkeypatch: Any, capsys: Any, tmp_path: Path
) -> None:
    """The served pass needs its planted-error proof in this file too.

    ``lint_served_canary`` runs under each served pass's own arguments, so a
    checker (or filterpattern) that waves every served document through
    must fail here before any served document is trusted -- the served twin
    of the two static canary tests above. Accept-everything is the planted
    fault: if the canary stopped rejecting, this test fails.
    """
    calls: list[list[str]] = []

    def accept_everything(args: list[str], paths: list[str | Path]) -> int:
        calls.append([*args, *(str(p) for p in paths)])
        return 0

    monkeypatch.setattr(lint_html, "run_vnu", accept_everything)
    assert lint_html.lint_served_canary(tmp_path) == 1
    assert "validated nothing" in capsys.readouterr().out
    canary = tmp_path / "served-canary.html"
    assert canary.read_text(encoding="utf-8") == lint_html.SERVED_CANARY
    assert calls == [
        [
            "--also-check-css",
            "--filterpattern",
            lint_html.TAILWIND_OUTPUT_FILTER,
            str(canary),
        ]
    ]
