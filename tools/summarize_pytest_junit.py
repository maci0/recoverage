"""Summarize a pytest JUnit report: suite time, top-10 slow tests, skips.

`make test` writes ``test-results/pytest.xml`` (CI uploads it, pass or
fail, and the test job prints this same summary into its step summary).
Neither consumer alone says how long the suite took, which test was
slowest, or WHY a test skipped when a maintainer reads the local run
vs the uploaded artifact -- so both run this one summarizer and print
the same lines. A missing report is said plainly, never taken as a
clean pass: the run that produced no report is the run to look at.
"""

from __future__ import annotations

import sys
import xml.etree.ElementTree as ET
from pathlib import Path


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
    total = sum(float(suite.get("time") or 0) for suite in suites)
    tests = sum(int(suite.get("tests") or 0) for suite in suites)
    failures = sum(int(suite.get("failures") or 0) for suite in suites)
    errors = sum(int(suite.get("errors") or 0) for suite in suites)
    skipped = sum(int(suite.get("skipped") or 0) for suite in suites)
    cases = [
        (
            float(case.get("time") or 0),
            f"{case.get('classname', '')}.{case.get('name', '')}",
        )
        for suite in suites
        for case in suite.iter("testcase")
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
    if not cases:
        lines.append(f"pytest junit: {path} holds no testsuite; no summary")
    return lines


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    markdown = "--markdown" in args
    paths = [arg for arg in args if arg != "--markdown"]
    path = Path(paths[0]) if paths else Path("test-results/pytest.xml")
    for line in summarize(path, markdown=markdown):
        print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
