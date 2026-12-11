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

import heapq
import math
import sys
import xml.etree.ElementTree as ET
from pathlib import Path


def _num(value: str | None) -> float:
    """Parsed float, or nan when absent/malformed/non-finite (refused by caller).

    pytest writes plain decimal spellings, so the spelling is checked
    (ASCII digits, one optional fraction, no sign, whitespace, separator
    or non-ASCII digit that ``float()`` would also take): ``"1_0"``,
    ``" 5 "`` and an Arabic-Indic run are refused rather than read as
    10, 5 and 12, and an empty or absent attribute is nan rather than
    the 0 ``float(value or 0)`` used to hand back. A negative duration
    is finite, so finiteness alone passed it through as a ``-5.00s``
    slowest case; the caller refuses it with the other malformed fields.
    """
    if value is None or value == "":
        return float("nan")
    whole, dot, frac = value.partition(".")
    if (
        "." in frac
        or not (whole.isascii() and frac.isascii())
        or not (whole or frac)
        or (whole and not whole.isdigit())
        or (dot and frac and not frac.isdigit())
    ):
        return float("nan")
    try:
        parsed = float(value)
    except ValueError:
        return float("nan")
    # A digit run past float range (`"9" * 400`) parses to inf, not an
    # exception: spell it nan so this helper's non-finite contract holds
    # for every caller, not only the ones that re-check finiteness.
    if not math.isfinite(parsed) or parsed > _MAX_TIME_SECONDS:
        return float("nan")
    return parsed


#: Largest suite/case time (in seconds) :func:`_num` hands back. A digit
#: run can be finite yet hold no meaning as a duration: ``"1" + "0" * 308``
#: is finite (just under DBL_MAX), and the renderings would format it as a
#: 309-digit integer the document never spelled, reading as an exact
#: figure rather than the float approximation it is. pytest writes
#: durations its clock measured, so anything past this is a malformed
#: report, not a slower suite.
_MAX_TIME_SECONDS: float = 31_536_000.0  # one year; still 8 digits at 2dp


def _count(value: str | None) -> int:
    """Parsed int, or -1 when absent/malformed (refused by caller).

    The spelling check is the same one ``_num`` makes: ``int()`` alone
    takes a sign, surrounding whitespace, ``_`` separators and digits
    from every Unicode Nd set, so ``"1_0"`` read as 10 tests and an
    Arabic-Indic count as its value. A negative count is also -1 here,
    so it cannot cancel a malformed suite's -1 against another suite's
    tests to reconcile a total no suite declared.
    """
    if value is None or value == "" or not value.isascii() or not value.isdigit():
        return -1
    try:
        return int(value)
    except ValueError:
        return -1


def _refusal(path: Path, why: str) -> list[str]:
    return [f"pytest junit: {path} refused ({why}); no summary"]


def summarize(path: Path, *, markdown: bool = False) -> list[str]:
    lines, _refused = _summarize(path, markdown=markdown)
    return lines


def _summarize(path: Path, *, markdown: bool = False) -> tuple[list[str], bool]:
    """(rendered lines, refused?) — the verdict carries the outcome the
    lines merely describe, so ``main`` never has to guess it back from
    substrings of test names or skip reasons."""
    if not path.is_file():
        return [
            (f"pytest junit: no report at {path} (run cancelled or failed before tests wrote one)")
        ], True
    try:
        # pytest's own report, written by this tree's gate: no
        # attacker-controlled entities, and no defusedxml dependency
        # for a stdlib-only summarizer CI also runs bare.
        root = ET.parse(path).getroot()  # noqa: S314
    except ET.ParseError as exc:
        return [f"pytest junit: {path} unreadable ({exc}); no summary"], True
    suites = [root] if root.tag == "testsuite" else list(root.iter("testsuite"))
    if not suites:
        return _refusal(path, "no testsuite element; fewer results than cases claimed"), True
    # One walk over the cases collects every fact the verdict and the
    # rendering read, instead of re-walking the tree per fact (identity,
    # duration, element counts, skip reasons, slowest list). The refusal
    # precedence is unchanged: nameless, then duplicate, then malformed,
    # then declared-count, then element-count, then the zero-test report.
    # A malformed count contributes one -1; checking the sums for a
    # negative total let a second suite's count cancel it back to the
    # declared total (``tests="x"`` beside ``tests="3"`` read as 2).
    # Each suite's spelling is judged on its own. A duration is
    # likewise never negative: ``time="-5"`` on a suite or a case is
    # malformed, not a finite -5.00s slowest entry.
    total = 0.0
    tests = failures = errors = skipped = 0
    malformed = False
    for suite in suites:
        total += _num(suite.get("time"))
        for attr in ("tests", "failures", "errors", "skipped"):
            value = _count(suite.get(attr))
            if value < 0:
                malformed = True
            elif attr == "tests":
                tests += value
            elif attr == "failures":
                failures += value
            elif attr == "errors":
                errors += value
            else:
                skipped += value
    if total < 0 or not math.isfinite(total):
        malformed = True
    # A test reported twice (and its sibling missing) or with no name is a
    # split/crashed run whose cases cannot be told apart: counts reconcile
    # in totals while per-test times name the wrong test. Refuse it like a
    # truncated report rather than summing a shorter, duplicated suite.
    nameless = False
    duplicates = 0
    seen: set[tuple[str | None, str | None]] = set()
    failures_elems = errors_elems = skipped_elems = 0
    skip_reasons: dict[str, int] = {}
    skipped_lines: list[str] = []
    # (time, name) in document order; the slowest list is selected from
    # this below with the same ordering a full reverse sort produced.
    cases: list[tuple[float, str]] = []
    case_count = 0
    for suite in suites:
        for case in suite.iter("testcase"):
            case_count += 1
            classname = case.get("classname")
            name = case.get("name")
            if not classname or not name:
                nameless = True
            identity = (classname, name)
            if identity in seen:
                duplicates += 1
            else:
                seen.add(identity)
            case_time = _num(case.get("time"))
            if not math.isfinite(case_time) or case_time < 0:
                malformed = True
            display = f"{classname or ''}.{name or ''}"
            cases.append((case_time, display))
            # Result elements are direct children of a testcase in pytest's
            # JUnit spelling (the shape _num/_count and the fixtures use);
            # counting them in one direct-children pass replaces three
            # full-subtree ``iter()`` walks per case, each re-traversing
            # every descendant the other two already visited.
            for node in case:
                if node.tag == "failure":
                    failures_elems += 1
                elif node.tag == "error":
                    errors_elems += 1
                elif node.tag == "skipped":
                    skipped_elems += 1
                    reason = (node.get("message") or "(no reason)").strip()
                    skip_reasons[reason] = skip_reasons.get(reason, 0) + 1
                    skipped_lines.append(
                        f"  skipped: {display}: {node.get('message') or '(no reason recorded)'}"
                    )
    if nameless:
        return _refusal(path, "a testcase carries no classname or name"), True
    if duplicates:
        return _refusal(
            path,
            f"{duplicates} duplicate testcase(s); "
            "a case reported twice cannot stand in for the case it displaced",
        ), True
    if malformed:
        return _refusal(path, "malformed or non-finite numeric field"), True
    if tests != case_count:
        return _refusal(
            path,
            f"{tests} tests declared but {case_count} testcase elements present",
        ), True
    # The declared failure/error/skip counts must also match the result
    # elements, or a report claiming e.g. 5 skipped with 1 <skipped/>
    # element summarizes a skip count no testcase carries. Reconcile
    # all three: a crash-truncated or hand-edited report that drops
    # result elements while keeping case elements is refused here
    # rather than read as a smaller clean run.
    if (failures, errors, skipped) != (failures_elems, errors_elems, skipped_elems):
        return _refusal(
            path,
            f"declared failures={failures} errors={errors} skipped={skipped} but "
            f"{failures_elems} failure, {errors_elems} error, {skipped_elems} "
            "skipped elements present",
        ), True
    if tests == 0:
        # Count reconciliation above passed trivially (0 == 0); an empty
        # report decides nothing and must not read as a clean suite.
        return _refusal(path, "declares 0 tests; an empty report is not a passing suite"), True
    # Only the slowest ten rows are ever rendered (five in markdown), so
    # select them rather than sorting every case. ``nlargest`` is the
    # documented equivalent of ``sorted(cases, reverse=True)[:10]`` on
    # the (time, name) tuples, tie order included.
    slowest = heapq.nlargest(10, cases)
    if markdown:
        lines = [
            "### Suite time and skips",
            f"- wall (sum of test phases): {total:.1f}s",
            (f"- tests: {tests}  failures: {failures}  errors: {errors}  skipped: {skipped}"),
            "- slowest tests:",
        ]
        lines.extend(f"  - {seconds:.2f}s {name}" for seconds, name in slowest[:5])
        if skip_reasons:
            lines.append("- skips by reason:")
            lines.extend(
                f"  - {count}x {reason}"
                for reason, count in sorted(skip_reasons.items(), key=lambda kv: (-kv[1], kv[0]))
            )
        else:
            lines.append("- skips: none")
        return lines, False
    lines = [f"pytest: {tests} tests, {skipped} skipped, suite {total:.1f}s"]
    lines.extend(f"  {seconds:6.2f}s  {name}" for seconds, name in slowest)
    lines.extend(skipped_lines)
    return lines, False


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    markdown = "--markdown" in args
    paths = [arg for arg in args if arg != "--markdown"]
    # Refuse a second positional (or a misspelt flag read as one): silently
    # summarizing only the first report lets CI name report B in its log
    # while the verdict came from report A — fewer results than the cases
    # the caller asked to judge, passing as a clean suite time.
    if len(paths) > 1 or any(arg.startswith("--") for arg in paths):
        print("pytest junit: refused (expected at most one report path); no summary")
        return 2
    path = Path(paths[0]) if paths else Path("test-results/pytest.xml")
    lines, refused = _summarize(path, markdown=markdown)
    for line in lines:
        print(line)
    # A missing/unreadable/refused/truncated report decides nothing: exit
    # nonzero so CI and `make test` cannot read it as a clean suite time.
    # The verdict is the parse outcome, never a substring search over the
    # rendered lines: a passing test named e.g. TestUnreadableDocument, or
    # a skip reason containing "refused", rendered those words and failed
    # an unchanged build, while a refusal whose wording changed would
    # have passed as a clean suite.
    return 2 if refused else 0


if __name__ == "__main__":
    raise SystemExit(main())
