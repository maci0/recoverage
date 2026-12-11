"""Summarize a pytest JUnit report: suite time, top-10 slow tests, skips.

A report whose declared counts do not match its testcase elements, or
whose numeric fields do not parse, is refused as truncated/malformed
rather than summarized as a smaller clean run: fewer result lines than
cases claimed must never read as a pass with a shorter suite time.
Nan/inf suite times likewise decide nothing and are refused.


`make test` writes ``test-results/pytest.xml`` (CI uploads it, pass or
fail, and the test job prints this same summary into its step summary).
Neither consumer alone says how long the suite took, which test was
slowest, or WHY a test skipped when a maintainer reads the local run
vs the uploaded artifact -- so both run this one summarizer and print
the same lines. A missing report is said plainly, never taken as a
clean pass: the run that produced no report is the run to look at.
"""

from __future__ import annotations

import math
import sys
import xml.etree.ElementTree as ET
from pathlib import Path


def _num(value: str | None) -> float:
    """Parsed float, or nan when absent/malformed/non-finite (refused by caller)."""
    try:
        out = float(value or 0)
    except ValueError:
        return float("nan")
    return out


def _count(value: str | None) -> int:
    """Parsed int, or -1 when malformed (refused by caller)."""
    try:
        return int(value or 0)
    except ValueError:
        return -1


def _refusal(path: Path, why: str) -> list[str]:
    return [f"pytest junit: {path} refused ({why}); no summary"]


def summarize(path: Path, *, markdown: bool = False) -> list[str]:
    if not path.is_file():
        return [
            (f"pytest junit: no report at {path} (run cancelled or failed before tests wrote one)")
        ]
    try:
        # pytest's own report, written by this tree's gate: no
        # attacker-controlled entities, and no defusedxml dependency
        # for a stdlib-only summarizer CI also runs bare.
        root = ET.parse(path).getroot()  # noqa: S314
    except ET.ParseError as exc:
        return [f"pytest junit: {path} unreadable ({exc}); no summary"]
    suites = [root] if root.tag == "testsuite" else list(root.iter("testsuite"))
    if not suites:
        return _refusal(path, "no testsuite element; fewer results than cases claimed")
    raw_cases = [case for suite in suites for case in suite.iter("testcase")]
    total = sum(_num(suite.get("time")) for suite in suites)
    tests = sum(_count(suite.get("tests")) for suite in suites)
    failures = sum(_count(suite.get("failures")) for suite in suites)
    errors = sum(_count(suite.get("errors")) for suite in suites)
    skipped = sum(_count(suite.get("skipped")) for suite in suites)
    if (
        tests < 0
        or failures < 0
        or errors < 0
        or skipped < 0
        or not math.isfinite(total)
        or any(not math.isfinite(_num(case.get("time"))) for case in raw_cases)
    ):
        return _refusal(path, "malformed or non-finite numeric field")
    if tests != len(raw_cases):
        return _refusal(
            path,
            f"{tests} tests declared but {len(raw_cases)} testcase elements present",
        )
    # The declared failure/error/skip counts must also match the result
    # elements, or a report claiming e.g. 5 skipped with 1 <skipped/>
    # element summarizes a skip count no testcase carries. Reconcile
    # all three: a crash-truncated or hand-edited report that drops
    # result elements while keeping case elements is refused here
    # rather than read as a smaller clean run.
    failures_elems = sum(len(list(case.iter("failure"))) for case in raw_cases)
    errors_elems = sum(len(list(case.iter("error"))) for case in raw_cases)
    skipped_elems = sum(len(list(case.iter("skipped"))) for case in raw_cases)
    if (failures, errors, skipped) != (failures_elems, errors_elems, skipped_elems):
        return _refusal(
            path,
            f"declared failures={failures} errors={errors} skipped={skipped} but "
            f"{failures_elems} failure, {errors_elems} error, {skipped_elems} "
            "skipped elements present",
        )
    if tests == 0:
        # Count reconciliation above passed trivially (0 == 0); an empty
        # report decides nothing and must not read as a clean suite.
        return _refusal(path, "declares 0 tests; an empty report is not a passing suite")
    cases = [
        (
            _num(case.get("time")),
            f"{case.get('classname', '')}.{case.get('name', '')}",
        )
        for case in raw_cases
    ]
    cases.sort(reverse=True)
    skip_reasons: dict[str, int] = {}
    for suite in suites:
        for case in suite.iter("testcase"):
            for node in case.iter("skipped"):
                reason = (node.get("message") or "(no reason)").strip()
                skip_reasons[reason] = skip_reasons.get(reason, 0) + 1
    if markdown:
        lines = [
            "### Suite time and skips",
            f"- wall (sum of test phases): {total:.1f}s",
            (f"- tests: {tests}  failures: {failures}  errors: {errors}  skipped: {skipped}"),
            "- slowest tests:",
        ]
        lines.extend(f"  - {seconds:.2f}s {name}" for seconds, name in cases[:5])
        if skip_reasons:
            lines.append("- skips by reason:")
            lines.extend(
                f"  - {count}x {reason}"
                for reason, count in sorted(skip_reasons.items(), key=lambda kv: (-kv[1], kv[0]))
            )
        else:
            lines.append("- skips: none")
        return lines
    lines = [f"pytest: {tests} tests, {skipped} skipped, suite {total:.1f}s"]
    lines.extend(f"  {seconds:6.2f}s  {name}" for seconds, name in cases[:10])
    for suite in suites:
        for case in suite.iter("testcase"):
            for node in case.iter("skipped"):
                message = node.get("message") or "(no reason recorded)"
                lines.append(
                    f"  skipped: {case.get('classname', '')}.{case.get('name', '')}: {message}"
                )
    return lines


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    markdown = "--markdown" in args
    paths = [arg for arg in args if arg != "--markdown"]
    path = Path(paths[0]) if paths else Path("test-results/pytest.xml")
    lines = summarize(path, markdown=markdown)
    for line in lines:
        print(line)
    # A missing/unreadable/refused/truncated report decides nothing: exit
    # nonzero so CI and `make test` cannot read it as a clean suite time.
    # The plain "no report" line and every "refused"/"unreadable" line are
    # the categorical refusals; a summarized run exits 0 only when its
    # declared counts matched its testcase elements.
    joined = "\n".join(lines)
    if "no report at" in joined or "unreadable" in joined or "refused" in joined:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
