"""The JUnit summarizer reconciles declared counts with result elements."""

from __future__ import annotations

import importlib.util
import subprocess
import sys
import threading
from pathlib import Path
from types import ModuleType

import pytest

_ROOT = Path(__file__).resolve().parent.parent
_TOOL = _ROOT / "tools" / "summarize_pytest_junit.py"


_MODULE: ModuleType | None = None
_LOAD_LOCK = threading.Lock()


def _load() -> ModuleType:
    # Loaded once: re-execing the tool per test re-ran its module body
    # (spec, importlib, exec) for every caller that only needed ``main``.
    # The check-then-exec is under a lock: two concurrent first callers
    # otherwise each exec the body and publish distinct module objects
    # (``sys.modules`` naming the loser's while the winner returns its own,
    # and a caller could observe another's half-initialised module).
    global _MODULE
    if _MODULE is not None:
        return _MODULE
    with _LOAD_LOCK:
        if _MODULE is not None:
            return _MODULE
        spec = importlib.util.spec_from_file_location("summarize_pytest_junit", _TOOL)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        _MODULE = module
        return module


def _write(tmp_path: Path, body: str) -> Path:
    path = tmp_path / "pytest.xml"
    path.write_text(body, encoding="utf-8")
    return path


def _run(path: Path, *extra: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(_TOOL), *extra, str(path)],
        capture_output=True,
        text=True,
        check=False,
    )


class TestDeclaredCountsAreReconciled:
    def test_declared_skips_must_match_skipped_elements(self, tmp_path: Path) -> None:
        path = _write(
            tmp_path,
            '<testsuite tests="2" failures="0" errors="0" skipped="5" time="1.0">'
            '<testcase classname="a" name="t1" time="0.5"/>'
            '<testcase classname="a" name="t2" time="0.5">'
            '<skipped message="why"/></testcase></testsuite>',
        )
        result = _run(path)
        assert result.returncode == 2
        assert "refused" in result.stdout
        assert "skipped=5" in result.stdout

    def test_declared_failures_must_match_failure_elements(self, tmp_path: Path) -> None:
        path = _write(
            tmp_path,
            '<testsuite tests="1" failures="1" errors="0" skipped="0" time="0">'
            '<testcase classname="a" name="t1" time="0"/></testsuite>',
        )
        result = _run(path)
        assert result.returncode == 2
        assert "failures=1" in result.stdout

    def test_a_failure_nested_below_its_case_is_refused(self, tmp_path: Path) -> None:
        # A failure nested in <system-out> is not a direct child, so the
        # direct-child count never sees it and the case reads passed
        # while the declared totals stay 0/0: fewer results than cases.
        path = _write(
            tmp_path,
            '<testsuite tests="1" failures="0" errors="0" skipped="0" time="1.0">'
            '<testcase classname="a" name="t1" time="0.5">'
            "<system-out><failure/></system-out></testcase></testsuite>",
        )
        result = _run(path)
        assert result.returncode == 2, result.stdout
        assert "refused" in result.stdout
        assert "pytest: 1 tests" not in result.stdout

    def test_a_case_with_two_result_elements_is_refused(self, tmp_path: Path) -> None:
        # Declared totals reconcile (1 failure + 1 error) but no case
        # carries a single outcome: pytest writes at most one result
        # element per case, so the pairing decides nothing.
        path = _write(
            tmp_path,
            '<testsuite tests="1" failures="1" errors="1" skipped="0" time="1.0">'
            '<testcase classname="a" name="t1" time="0.5"><failure/><error/>'
            "</testcase></testsuite>",
        )
        result = _run(path)
        assert result.returncode == 2, result.stdout
        assert "refused" in result.stdout

    def test_matching_counts_summarize(self, tmp_path: Path) -> None:
        path = _write(
            tmp_path,
            '<testsuite tests="2" failures="0" errors="0" skipped="1" time="1.0">'
            '<testcase classname="a" name="t1" time="0.5"/>'
            '<testcase classname="a" name="t2" time="0.5">'
            '<skipped message="why"/></testcase></testsuite>',
        )
        result = _run(path)
        assert result.returncode == 0
        assert "1 skipped" in result.stdout
        assert "skipped: a.t2: why" in result.stdout

    def test_zero_test_report_is_refused_in_both_modes(self, tmp_path: Path) -> None:
        module = _load()
        path = _write(
            tmp_path,
            '<testsuite tests="0" failures="0" errors="0" skipped="0" time="0"></testsuite>',
        )
        for markdown in (False, True):
            # summarize() must not hand a refused report back as summary
            # lines a caller can read as a clean verdict: it raises,
            # naming the refusal, and only _summarize/main render it.
            with pytest.raises(ValueError, match="refused"):
                module.summarize(path, markdown=markdown)
            lines, refused = module._summarize(path, markdown=markdown)
            assert refused
            assert any("refused" in line for line in lines), lines
        assert _run(path).returncode == 2
        assert _run(path, "--markdown").returncode == 2

    def test_a_directory_at_the_report_path_is_refused_not_a_crash(self, tmp_path: Path) -> None:
        # A directory where the report should be: ``is_file`` refuses it
        # before the parse, so main exits 2 (refused) rather than letting
        # IsADirectoryError escape past the verdict as a traceback.
        report_dir = tmp_path / "pytest.xml"
        report_dir.mkdir()
        result = _run(report_dir)
        assert result.returncode == 2, result.stdout + result.stderr
        assert "no report" in result.stdout
        assert "Traceback" not in result.stderr

    @pytest.mark.parametrize("results", [["<failure/>"], ["<error/>"], ["<failure/>", "<error/>"]])
    def test_a_failed_report_is_not_a_passing_suite(
        self, tmp_path: Path, results: list[str]
    ) -> None:
        # Declared counts match their elements, so reconciliation passes;
        # exit 0 then printed a clean line naming only tests and skipped
        # over a failed case, and CI/`make test` (which propagate only a
        # nonzero summary) read a switched/merged report as a pass. One
        # result element per case (two on one case refuses earlier, for
        # a different reason, and would not pin this arm).
        failures = results.count("<failure/>")
        errors = results.count("<error/>")
        cases = "".join(
            f'<testcase classname="a" name="t{i}" time="0.5">{result}</testcase>'
            for i, result in enumerate(results, 1)
        )
        path = _write(
            tmp_path,
            f'<testsuite tests="{len(results)}" failures="{failures}" errors="{errors}" '
            f'skipped="0" time="0.5">{cases}</testsuite>',
        )
        for extra in ((), ("--markdown",)):
            result = _run(path, *extra)
            assert result.returncode == 2, result.stdout
            assert "refused" in result.stdout
            assert "pytest: 1 tests" not in result.stdout

    def test_an_all_skipped_report_is_refused_in_both_modes(self, tmp_path: Path) -> None:
        # Reconciliation passes (1 declared skip, 1 <skipped/> element)
        # but no case ran: a run that did no work decides nothing, and
        # the full-suite callers set RECOVERAGE_REQUIRE_*=1 so a genuine
        # passing run there is never all-skipped. A partial skip still
        # summarizes (test_matching_counts_summarize).
        path = _write(
            tmp_path,
            '<testsuite tests="1" failures="0" errors="0" skipped="1" time="0.5">'
            '<testcase classname="a" name="t1" time="0.5">'
            '<skipped message="why"/></testcase></testsuite>',
        )
        for extra in ((), ("--markdown",)):
            result = _run(path, *extra)
            assert result.returncode == 2, result.stdout
            assert "refused" in result.stdout
            assert "skipped" in result.stdout
            # The refusal names why every case skipped, not only that
            # none ran: an all-skipped leg that hides the missing tool
            # or document behind a bare count is a silent skip in the
            # one line the gate leaves behind.
            assert "1x why" in result.stdout, result.stdout
            assert "pytest: 1 tests" not in result.stdout

    def test_missing_report_exit_propagates_through_make_recipe(self) -> None:
        # The `make test` recipe must not mask a summarizer refusal (exit 2)
        # behind a passing pytest exit (0): the recipe captures both.
        makefile = (_ROOT / "Makefile").read_text(encoding="utf-8")
        assert "summary_status" in makefile
        assert "pytest passed but its JUnit report was missing or refused" in makefile


def test_summarizer_refuses_duplicate_and_nameless_cases(tmp_path: Path) -> None:
    # A case reported twice (its sibling vanished) reconciles in totals
    # while naming the wrong test twice; a nameless case names nothing.
    # Both must refuse: exit 2, so neither `make test` nor CI's summary
    # step reads the report as the suite's kept times.
    duplicate = (
        '<testsuite tests="2" failures="0" errors="0" skipped="0" time="2.0">'
        '<testcase classname="a" name="t1" time="1.0"/>'
        '<testcase classname="a" name="t1" time="1.0"/></testsuite>'
    )
    nameless = (
        '<testsuite tests="1" failures="0" errors="0" skipped="0" time="1.0">'
        '<testcase time="1.0"/></testsuite>'
    )
    for body, needle in (
        (duplicate, "duplicate testcase"),
        (nameless, "no classname or name"),
    ):
        result = _run(_write(tmp_path, body))
        assert result.returncode == 2, result.stdout
        assert needle in result.stdout, result.stdout


def test_summarizer_refuses_truncated_report(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        '<testsuite tests="3" failures="0" errors="0" skipped="0" time="1.0">'
        '<testcase classname="a" name="t1" time="0.5"/></testsuite>',
    )
    result = _run(path)
    assert result.returncode == 2
    assert "tests=3" in result.stdout and "1 testcase" in result.stdout


def test_a_passing_test_named_unreadable_does_not_fail_the_summary(tmp_path: Path) -> None:
    # The verdict must come from the parse outcome, not from searching the
    # rendered lines: TestUnreadableDocumentIsNotAnEmptyTarget is a passing
    # test in this suite, and its name alone used to make main() exit 2 on
    # an unchanged build. The same for a skip reason carrying "refused".
    body = (
        '<testsuite tests="2" failures="0" errors="0" skipped="1" time="2.0">'
        '<testcase classname="tests.test_server.TestUnreadableDocumentIsNotAnEmptyTarget" '
        'name="test_unreadable_document_is_not_empty" time="1.5"/>'
        '<testcase classname="a" name="t2" time="0.5">'
        '<skipped message="refused: no bun on PATH"/></testcase></testsuite>'
    )
    for markdown in (False, True):
        result = _run(_write(tmp_path, body), *(["--markdown"] if markdown else []))
        assert result.returncode == 0, result.stdout


def test_a_second_report_path_is_refused_not_ignored(tmp_path: Path) -> None:
    """A gate naming two reports must not judge only the first.

    ``main`` used to take ``paths[0]`` and drop the rest, so
    ``summarize a.xml b.xml`` exited 0 on a clean suite while the
    caller believed both were judged - fewer results than cases, read
    as a pass. An unknown flag read as a second path refuses the same
    way.
    """
    path = _write(
        tmp_path,
        '<testsuite tests="1" failures="0" errors="0" skipped="0" time="0.1">'
        '<testcase classname="a" name="t1" time="0.1"/></testsuite>',
    )
    for extra in (str(path), "--bogus"):
        result = _run(path, extra)
        assert result.returncode == 2, (extra, result.stdout, result.stderr)
        assert "refused" in result.stdout
        assert "pytest: 1 tests" not in result.stdout


def test_slowest_selection_matches_a_full_sort_on_every_row(tmp_path: Path) -> None:
    """The slowest-10 selection equals ``sorted(..., reverse=True)[:10]``.

    ``summarize`` selects the rendered rows with ``heapq.nlargest(10,
    cases)`` and claims the documented equivalence to a full reverse
    sort, tie order included.  The cases above hold one or two rows, so
    a drift in the selection count or its tie handling -- ``nlargest(9, ...)``,
    or a key that drops the name -- kept every existing assertion green
    while the rendered slowest list changed.  This names fifteen cases
    whose 1.0s tie group straddles the ten-row boundary, so the cut
    itself is judged, in both renderings (markdown takes the first five
    of the same selection), against an independent full-sort restatement.
    """
    module = _load()
    plan = [
        ("a", "t01", 2.0),
        ("a", "t02", 1.0),
        ("a", "t03", 2.0),
        ("b", "t04", 1.0),
        ("b", "t05", 3.0),
        ("b", "t06", 1.0),
        ("b", "t07", 2.0),
        ("b", "t08", 0.5),
        ("b", "t09", 3.0),
        ("b", "t10", 1.0),
        ("b", "t11", 2.0),
        ("b", "t12", 0.5),
        ("b", "t13", 1.0),
        ("b", "t14", 2.0),
        ("c", "t15", 0.25),
    ]
    cases_xml = "".join(
        f'<testcase classname="{classname}" name="{name}" time="{seconds}"/>'
        for classname, name, seconds in plan
    )
    total = sum(seconds for _classname, _name, seconds in plan)
    path = _write(
        tmp_path,
        f'<testsuite tests="{len(plan)}" failures="0" errors="0" skipped="0" '
        f'time="{total}">{cases_xml}</testsuite>',
    )
    expected = sorted(
        ((seconds, f"{classname}.{name}") for classname, name, seconds in plan),
        reverse=True,
    )[:10]
    assert len(expected) == 10
    plain = module.summarize(path)
    assert plain[0] == f"pytest: {len(plan)} tests, 0 skipped, suite-sum {total:.1f}s"
    assert plain[1:] == [f"  {seconds:6.2f}s  {name}" for seconds, name in expected], plain
    markdown_lines = module.summarize(path, markdown=True)
    assert markdown_lines[4:9] == [
        f"  - {seconds:.2f}s {name}" for seconds, name in expected[:5]
    ], markdown_lines


def test_suites_cannot_trade_counts_between_them(tmp_path: Path) -> None:
    # Totals-only reconciliation let suite A carry the failure element
    # while suite B declared it (and the mirror for test counts): the
    # sums matched, so a report misattributing which suite failed read
    # as a clean summary. Each suite must reconcile against its own
    # elements, in both modes.
    swapped_failure = (
        "<testsuites>"
        '<testsuite tests="1" failures="0" errors="0" skipped="0" time="1">'
        '<testcase classname="a" name="t1" time="0.5"><failure/></testcase></testsuite>'
        '<testsuite tests="1" failures="1" errors="0" skipped="0" time="1">'
        '<testcase classname="a" name="t2" time="0.5"/></testsuite>'
        "</testsuites>"
    )
    swapped_tests = (
        "<testsuites>"
        '<testsuite tests="2" failures="0" errors="0" skipped="0" time="1">'
        '<testcase classname="a" name="t1" time="0.5"/></testsuite>'
        '<testsuite tests="0" failures="0" errors="0" skipped="0" time="1">'
        '<testcase classname="a" name="t2" time="0.5"/></testsuite>'
        "</testsuites>"
    )
    for body in (swapped_failure, swapped_tests):
        for markdown in (False, True):
            result = _run(_write(tmp_path, body), *(["--markdown"] if markdown else []))
            assert result.returncode == 2, (markdown, result.stdout)
            assert "refused" in result.stdout
            assert "pytest:" not in result.stdout


def test_a_case_with_two_results_is_refused(tmp_path: Path) -> None:
    # pytest emits at most one of failure/error/skipped per testcase.
    # Two on one case (a failure beside a skip, two failures) reconcile
    # in element totals while the case decided two ways at once; the
    # skip rendering then hid the failure beside it.
    for results in ("<failure/><skipped message='why'/>", "<failure/><failure/>"):
        body = (
            '<testsuite tests="1" failures="1" errors="0" skipped="1" time="1">'
            f'<testcase classname="a" name="t1" time="0.5">{results}</testcase></testsuite>'
        )
        result = _run(_write(tmp_path, body))
        assert result.returncode == 2, result.stdout
        assert "more than one" in result.stdout


def test_concurrent_first_load_publishes_one_module() -> None:
    """Concurrent first ``_load()`` callers share one exec, not one per thread.

    Without the guard each racer exec'd the tool body and published a
    distinct module object while ``sys.modules`` named another's.
    """
    import threading

    global _MODULE
    saved, _MODULE = _MODULE, None
    sys.modules.pop("summarize_pytest_junit", None)
    try:
        barrier = threading.Barrier(8)
        got: list[ModuleType] = []

        def load() -> None:
            barrier.wait()
            got.append(_load())

        threads = [threading.Thread(target=load, daemon=True) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)
        assert not any(thread.is_alive() for thread in threads)
        assert len({id(module) for module in got}) == 1
        assert sys.modules["summarize_pytest_junit"] is got[0]
    finally:
        _MODULE = saved


@pytest.mark.parametrize("markdown", [False, True])
def test_summarize_entrypoint(tmp_path: Path, markdown: bool) -> None:
    """Exit 0 alone would pass with the two output shapes swapped.

    Both modes must name the one case; the plain line and the markdown
    bullets are distinct strings, so a dropped `--markdown` branch (or
    inverted flag) fails here rather than in CI's step summary.
    """
    _ = _load()
    path = _write(
        tmp_path,
        '<testsuite tests="1" failures="0" errors="0" skipped="0" time="0.1">'
        '<testcase classname="a" name="t1" time="0.1"/></testsuite>',
    )
    args = ["--markdown"] if markdown else []
    result = _run(path, *args)
    assert result.returncode == 0, result.stdout + result.stderr
    if markdown:
        assert "### Suite time and skips" in result.stdout, result.stdout
        assert "- slowest tests:" in result.stdout, result.stdout
        assert "  - 0.10s a.t1" in result.stdout, result.stdout
        assert "pytest: 1 tests" not in result.stdout, result.stdout
    else:
        assert "pytest: 1 tests, 0 skipped, suite-sum 0.1s" in result.stdout, result.stdout
        assert "    0.10s  a.t1" in result.stdout, result.stdout
        assert "### Suite time" not in result.stdout, result.stdout


@pytest.mark.parametrize("markdown", [False, True])
def test_summarizer_refuses_a_finite_time_no_clock_could_measure(
    tmp_path: Path, markdown: bool
) -> None:
    """A finite digit run past any measurable duration is malformed, not slow.

    ``"1" + "0" * 308`` parses to a finite float just under DBL_MAX, and
    the renderings formatted it as a 309-digit integer the document
    never spelled -- an invented exact figure, where the suite line is
    read as the measured wall time. pytest writes durations its clock
    measured, so past the cap the report is refused like the non-finite
    spellings, in both output shapes.
    """
    huge = "1" + "0" * 308
    path = _write(
        tmp_path,
        f'<testsuite tests="1" failures="0" errors="0" skipped="0" time="{huge}">'
        f'<testcase classname="a" name="t1" time="{huge}"/></testsuite>',
    )
    result = _run(path, *(["--markdown"] if markdown else []))
    assert result.returncode == 2, result.stdout
    assert "refused" in result.stdout
    assert "pytest: 1 tests" not in result.stdout


@pytest.mark.parametrize("markdown", [False, True])
def test_suite_times_sum_in_exact_hundredths(tmp_path: Path, markdown: bool) -> None:
    """Ten 0.1s suites sum to 1.0s, and 2.675s renders as 2.68s.

    As binary floats the suite sum was 0.9999999999999999 and the
    slowest-case rendering of ``2.675`` was ``2.67`` -- the spelled
    decimal was lost through the float parse, so the printed wall time
    and slowest list named figures the report never carried. Times are
    kept as integer hundredths from the parse, which is exact at the
    report's own scale; a third fraction digit rounds half-even on the
    exact decimal remainder.
    """
    suites = "".join(
        f'<testsuite tests="1" failures="0" errors="0" skipped="0" time="2.7">'
        f'<testcase classname="a" name="t{i}" time="2.675"/></testsuite>'
        for i in range(10)
    )
    path = _write(tmp_path, f"<testsuites>{suites}</testsuites>")
    result = _run(path, *(["--markdown"] if markdown else []))
    assert result.returncode == 0, result.stdout
    if markdown:
        assert "- suite time (sum of suites): 27.0s" in result.stdout, result.stdout
        assert "  - 2.68s a.t9" in result.stdout, result.stdout
    else:
        assert "pytest: 10 tests, 0 skipped, suite-sum 27.0s" in result.stdout, result.stdout
        assert "    2.68s  a.t9" in result.stdout, result.stdout


def test_suite_shorter_than_its_case_is_refused(tmp_path: Path) -> None:
    """A suite time below a testcase inside it cannot come from one run.

    Sequential spellings sum the cases; parallel ones span at least the
    longest case -- either way the suite time covers every case it holds.
    A suite-sum printed under a longer case judged a faster run than the
    case times in the same report carried, so CI read a switched or
    truncated report as the quicker suite. One hundredth of rounding
    grace (both spellings round to hundredths) still summarizes.
    """
    short = (
        '<testsuite tests="1" failures="0" errors="0" skipped="0" time="0.01">'
        '<testcase classname="a" name="t" time="9.00"/></testsuite>'
    )
    result = _run(_write(tmp_path, short))
    assert result.returncode == 2, result.stdout
    assert "shorter than" in result.stdout
    assert "pytest: 1 tests" not in result.stdout
    grace = (
        '<testsuite tests="1" failures="0" errors="0" skipped="0" time="2.67">'
        '<testcase classname="a" name="t" time="2.68"/></testsuite>'
    )
    result = _run(_write(tmp_path, grace))
    assert result.returncode == 0, result.stdout
    assert "suite-sum 2.7s" in result.stdout


def test_per_case_tidy_skips_collapse_to_one_counted_reason(tmp_path: Path) -> None:
    """24 tidy xfails differing only by case name print as one `24x` line.

    The Potato tidy arm xfails once per render case with the case name
    inside its message, so verbatim counting printed 24 skip lines and
    buried every other skip reason. The collapsed key keeps the count;
    a non-tidy skip still lists under its own reason.
    """
    cases = "".join(
        f'<testcase classname="tests.test_potato" name="case{i}" time="0.01">'
        f'<skipped message="INCONCLUSIVE html5 tidy (html5 tidy not available) on case{i}; '
        'install HTML Tidy 5 to judge this arm (CONTRIBUTING)" type="pytest.xfail"/></testcase>'
        for i in range(24)
    )
    cases += (
        '<testcase classname="a" name="other" time="0.01">'
        '<skipped message="some other reason" type="pytest.skip"/></testcase>'
    )
    cases += '<testcase classname="a" name="ran" time="0.01"/>'
    body = (
        '<testsuite tests="26" failures="0" errors="0" skipped="25" time="1.00">'
        f"{cases}</testsuite>"
    )
    result = _run(_write(tmp_path, body), "--markdown")
    assert result.returncode == 0, result.stdout
    assert "24x INCONCLUSIVE html5 tidy (per-case; install HTML Tidy 5 to judge)" in result.stdout
    assert result.stdout.count("INCONCLUSIVE html5 tidy") == 1, result.stdout
    assert "1x some other reason" in result.stdout
