"""Summarize a pytest JUnit report: suite time, top-10 slow tests, skips.

A report whose declared counts do not match its testcase elements, or
whose numeric fields do not parse, is refused as truncated/malformed
rather than summarized as a smaller clean run: fewer result lines than
cases claimed must never read as a pass with a shorter suite time. A
suite time shorter than a testcase time inside it is refused the same
way: no run, sequential or parallel, takes less time than a case it
contains, so the suite-sum would be a fabricated fast verdict over
times from a different run.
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
import sys
import xml.etree.ElementTree as ET
from pathlib import Path


def _num_hundredths(value: str | None) -> int:
    """Parsed duration in hundredths of a second, or -1 when malformed.

    Durations are money-like quantities at this boundary: a decimal the
    report spelled, summed and re-rendered. Summing them as binary floats
    loses the spelled value (`0.1` ten times is `0.9999999999999999`, and
    `2.675` formats as `2.67`), so the spelling check of the old float
    parser is kept -- ASCII digits, one optional fraction, no sign,
    whitespace, separator or non-ASCII digit -- and the value is then
    read as an exact integer count of hundredths, never through a
    ``float()``. A spelling carrying more than two fraction digits
    rounds to the nearest hundredth, half-even on the exact decimal
    remainder (the tie rule ``format`` applied, minus its binary error).
    An empty or absent attribute is -1 rather than the 0 a defaulting
    parse used to hand back; a negative duration cannot be spelled here
    (the sign fails the digit check), so -1 covers malformed alike.
    """
    if value is None or value == "":
        return -1
    whole, dot, frac = value.partition(".")
    if (
        "." in frac
        or not (whole.isascii() and frac.isascii())
        or not (whole or frac)
        or (whole and not whole.isdigit())
        or (dot and frac and not frac.isdigit())
    ):
        return -1
    # Past the cap without ever converting an arbitrarily long digit run
    # (``int()`` itself refuses >4300 digits): leading zeros carry no
    # magnitude, and the cap is 8 digits, so a longer stripped run is
    # past it by construction.
    stripped = whole.lstrip("0")
    if len(stripped) > 8:
        return -1
    hundredths = int(stripped or "0") * 100
    if frac:
        hundredths += int((frac + "00")[:2])
        rest = frac[2:]
        if rest and (
            rest[0] > "5"
            or (rest[0] == "5" and (any(digit != "0" for digit in rest[1:]) or hundredths % 2))
        ):
            hundredths += 1
    if hundredths > _MAX_TIME_HUNDREDTHS:
        return -1
    return hundredths


#: Largest suite/case time in hundredths of a second (see
#: :func:`_num_hundredths`): one year. A digit run can be finite yet hold
#: no meaning as a duration (``"1" + "0" * 308`` is finite as a float),
#: and pytest writes durations its clock measured, so anything past this
#: is a malformed report, not a slower suite. Integer on purpose: the
#: cap check is part of the exact parse, not a float comparison after it.
_MAX_TIME_HUNDREDTHS: int = 3_153_600_000


def _format_hundredths(hundredths: int, digits: int) -> str:
    """A hundredths count rendered at *digits* (1 or 2) decimal places.

    Only reached for a non-negative count (every malformed -1 refused
    the report first). Two places is exact. One place rounds the last
    hundredth half-even -- the tie rule ``format`` applied to the old
    float total, kept so a total like 0.25s still reads "0.2s" -- on the
    exact decimal value rather than its binary approximation.
    """
    if digits == 2:
        return f"{hundredths // 100}.{hundredths % 100:02d}"
    tenths, rem = divmod(hundredths, 10)
    if rem > 5 or (rem == 5 and tenths % 2):
        tenths += 1
    return f"{tenths // 10}.{tenths % 10}"


def _count(value: str | None) -> int:
    """Parsed int, or -1 when absent/malformed (refused by caller).

    The spelling check is the same one ``_num_hundredths`` makes: ``int()`` alone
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


def _has_stray_result(case: ET.Element) -> bool:
    """A result element below *case* that is not its direct child.

    Direct children are the counted shape; anything deeper belongs to
    no case the verdict counts. Nested testcases own their subtree, so
    the walk does not descend into one.
    """
    stack = [(child, 1) for child in case]
    while stack:
        node, depth = stack.pop()
        if node.tag == "testcase":
            continue
        if depth > 1 and node.tag in ("failure", "error", "skipped"):
            return True
        stack.extend((child, depth + 1) for child in node)
    return False


def _refusal(path: Path, why: str) -> list[str]:
    return [f"pytest junit: {path} refused ({why}); no summary"]


def summarize(path: Path, *, markdown: bool = False) -> list[str]:
    """Rendered lines of a report that was not refused.

    A refused report raises :class:`ValueError` naming the refusal line
    instead of returning it as if it were a summary: returning the lines
    (the spelling this had) let a caller that reads only the returned
    text pass a refused report as a clean suite time, with no flag left
    to check.  Callers that must render even a refusal use
    :func:`_summarize` (or ``main``, which exits 2 on a refusal).
    """
    lines, refused = _summarize(path, markdown=markdown)
    if refused:
        raise ValueError(lines[0] if lines else f"pytest junit: {path} refused; no summary")
    return lines


def _summarize(path: Path, *, markdown: bool = False) -> tuple[list[str], bool]:
    """(rendered lines, refused?) — the verdict carries the outcome the
    lines merely describe, so ``main`` never has to guess it back from
    substrings of test names or skip reasons."""
    if not path.is_file():
        # A missing report decides nothing. A directory (or any non-file)
        # at this path is the same refusal, never an empty parse below:
        # ``ET.parse`` on a directory raises IsADirectoryError, not the
        # ParseError caught next, and escaping main would crash instead
        # of refusing.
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
    except OSError as exc:
        # Unreadable between the is_file check and the parse (a race, a
        # permission): the same refusal, never a traceback past main's
        # exit-2 verdict.
        return [f"pytest junit: {path} unreadable ({exc}); no summary"], True
    suites = [root] if root.tag == "testsuite" else list(root.iter("testsuite"))
    if not suites:
        return _refusal(path, "no testsuite element; fewer results than cases claimed"), True
    # A testcase outside every testsuite is a case no declared count
    # covers: the loops below only walk suite children, so a stray case
    # was silently dropped while the suite reconciled clean. Refuse a
    # report carrying cases the verdict never counted, the same way a
    # short report is refused: fewer results than cases present. The
    # count itself is taken after the case loop below (``case_count``):
    # the refusal precedence is unchanged because it still precedes the
    # nameless/duplicate checks, and when the suites are top-level
    # (pytest's shape: the root, or root's direct children, whose
    # subtrees are disjoint) the stray count is the root's testcase
    # total minus the loop's -- one counting walk, no per-case identity
    # set held beside the tree. A suite nested inside another takes the
    # identity-set form, whose distinct count the subtraction cannot name.
    child_ids = {id(child) for child in root}
    top_level = root.tag == "testsuite" or all(id(suite) in child_ids for suite in suites)
    in_suites: set[int] | None = None
    if not top_level:
        in_suites = {id(case) for suite in suites for case in suite.iter("testcase")}
    # One walk over the cases collects every fact the verdict and the
    # rendering read, instead of re-walking the tree per fact (identity,
    # duration, element counts, skip reasons, slowest list). The refusal
    # precedence is: stray, nameless, duplicate, multi-result, malformed,
    # then per-suite declared-count, then totals, then the zero-test report.
    # A malformed count contributes one -1; checking the sums for a
    # negative total let a second suite's count cancel it back to the
    # declared total (``tests="x"`` beside ``tests="3"`` read as 2).
    # Each suite's spelling is judged on its own. A duration is
    # likewise never negative: ``time="-5"`` on a suite or a case is
    # malformed, not a finite -5.00s slowest entry.
    # Suite times accumulate in integer hundredths (see _num_hundredths):
    # ten 0.1s suites sum to exactly 100 hundredths, not the float sum
    # 0.9999999999999999. A malformed suite time contributes -1 below and
    # refuses the report before any rendering reads the total.
    total_hundredths = 0
    tests = failures = errors = skipped = 0
    malformed = False
    # Declared counts per suite, in suite order. The reconciliation below
    # judges each suite against its own testcase elements, not only the
    # totals: totals-only let two suites trade a failure (or a test count)
    # between them and still read clean, so a report naming the wrong
    # suite as failing passed its verdict.
    declared: list[tuple[int, int, int, int]] = []
    suite_times: list[int] = []
    for suite in suites:
        suite_hundredths = _num_hundredths(suite.get("time"))
        if suite_hundredths < 0:
            malformed = True
        suite_times.append(suite_hundredths)
        total_hundredths += suite_hundredths
        d_tests = d_failures = d_errors = d_skipped = 0
        for attr in ("tests", "failures", "errors", "skipped"):
            value = _count(suite.get(attr))
            if value < 0:
                malformed = True
                value = -1
            if attr == "tests":
                tests += max(value, 0) if value >= 0 else 0
                d_tests = value
            elif attr == "failures":
                failures += max(value, 0) if value >= 0 else 0
                d_failures = value
            elif attr == "errors":
                errors += max(value, 0) if value >= 0 else 0
                d_errors = value
            else:
                skipped += max(value, 0) if value >= 0 else 0
                d_skipped = value
        declared.append((d_tests, d_failures, d_errors, d_skipped))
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
    # (hundredths, name) in document order; the slowest list is selected
    # from this below with the same ordering a full reverse sort produced.
    # Integer hundredths sort exactly: floats spelled 2.675 and 2.68
    # would compare by their binary approximations, not their values.
    cases: list[tuple[int, str]] = []
    case_count = 0
    # Per-suite element counts beside the totals (see the per-suite
    # reconciliation below), plus a case carrying more than one result
    # element: pytest emits at most one of failure/error/skipped per
    # testcase, so two on one case (or a failure beside a skip) is a
    # hand-edited/truncated merge whose declared counts can reconcile
    # in totals while the case itself decided two ways at once. A case
    # whose result elements disagree with its own time likewise decides
    # nothing: a passed case carries none, a case carrying
    # failure/error is not a pass. Without this a report could move a
    # failure onto a case by nesting it (counted for nothing, below) or
    # by pairing two result elements with one case while the declared
    # totals still reconciled across the suite, and read clean on a run
    # that failed.
    per_suite: list[list[int]] = []
    # Longest testcase time in hundredths per suite, beside ``per_suite``:
    # a suite's span (sequential sum or parallel wall span) cannot be
    # shorter than a case inside it, so a suite time below its longest
    # case names times from different runs. Refused below with the
    # per-suite counts, after the malformed arm (a -1 here is malformed's
    # own verdict, never this one's).
    per_suite_max_case: list[int] = []
    result_mismatch = False
    for suite in suites:
        suite_counts = [0, 0, 0, 0]  # cases, failures, errors, skipped
        per_suite.append(suite_counts)
        per_suite_max_case.append(0)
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
            case_hundredths = _num_hundredths(case.get("time"))
            if case_hundredths < 0:
                malformed = True
            elif case_hundredths > per_suite_max_case[-1]:
                per_suite_max_case[-1] = case_hundredths
            display = f"{classname or ''}.{name or ''}"
            cases.append((case_hundredths, display))
            # Result elements are direct children of a testcase in pytest's
            # JUnit spelling (the shape _num_hundredths/_count and the fixtures use);
            # counting them in one direct-children pass replaces three
            # full-subtree ``iter()`` walks per case, each re-traversing
            # every descendant the other two already visited.
            suite_counts[0] += 1
            case_results = 0
            for node in case:
                if node.tag == "failure":
                    failures_elems += 1
                    suite_counts[1] += 1
                    case_results += 1
                elif node.tag == "error":
                    errors_elems += 1
                    suite_counts[2] += 1
                    case_results += 1
                elif node.tag == "skipped":
                    skipped_elems += 1
                    suite_counts[3] += 1
                    case_results += 1
                    raw_message = node.get("message")
                    reason = (raw_message or "(no reason)").strip()
                    # The Potato tidy arm xfails once per render case
                    # with a per-case message (`INCONCLUSIVE html5 tidy
                    # (...) on <case>; install ...`): counted verbatim
                    # they print as 24 skip lines differing only by case
                    # name and bury every other skip. Collapse them to
                    # one key (the count still shows, `24x ...`) while
                    # the per-case lines keep each verdict findable.
                    if reason.startswith("INCONCLUSIVE html5 tidy"):
                        reason = "INCONCLUSIVE html5 tidy (per-case; install HTML Tidy 5 to judge)"
                    skip_reasons[reason] = skip_reasons.get(reason, 0) + 1
                    skipped_lines.append(
                        f"  skipped: {display}: {raw_message or '(no reason recorded)'}"
                    )
            # pytest writes at most one result element per case (a case
            # fails, errors, or is skipped, never two of those). More
            # than one means the declared totals reconcile while no
            # case carries the outcome the totals claim.
            if case_results > 1:
                result_mismatch = True
            # A result element below the case but not as its direct
            # child is outside pytest's spelling: the pass above never
            # counts it, so a failure nested in e.g. <system-out>
            # vanished while the case read as passed. Walk this case's
            # subtree without descending into a nested testcase (its
            # results belong to that case's own iteration) and flag any
            # failure/error/skipped found deeper than a direct child.
            if _has_stray_result(case):
                result_mismatch = True
    if in_suites is not None:
        stray = sum(1 for case in root.iter("testcase") if id(case) not in in_suites)
    else:
        stray = sum(1 for _case in root.iter("testcase")) - case_count
    if stray:
        return _refusal(
            path, f"{stray} testcase element(s) outside any testsuite; not counted"
        ), True
    if nameless:
        return _refusal(path, "a testcase carries no classname or name"), True
    if duplicates:
        return _refusal(
            path,
            f"{duplicates} duplicate testcase(s); "
            "a case reported twice cannot stand in for the case it displaced",
        ), True
    if result_mismatch:
        return _refusal(
            path,
            "a testcase carries more than one result element or a result "
            "element outside its direct children; its outcome decides nothing",
        ), True
    if malformed:
        return _refusal(path, "malformed or non-finite numeric field"), True
    # Each suite against its own elements (see ``declared`` above): a
    # totals-only match let suites trade counts and pass misattributed.
    # Nested suites double-count their cases above and refuse as
    # duplicates before this arm, so no suite is judged twice here.
    for suite_declared, suite_counts in zip(declared, per_suite, strict=True):
        if tuple(suite_counts) != suite_declared:
            return _refusal(
                path,
                f"declared tests={suite_declared[0]} failures={suite_declared[1]} "
                f"errors={suite_declared[2]} skipped={suite_declared[3]} but "
                f"{suite_counts[0]} testcase, {suite_counts[1]} failure, "
                f"{suite_counts[2]} error, {suite_counts[3]} skipped elements in one suite",
            ), True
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
    # One rounding step of grace: both spellings round to hundredths, so a
    # true span equal to the longest case can spell one hundredth apart.
    # More than that is not rounding: the suite-sum would judge a run
    # shorter than a case inside it, passing a slower suite as faster.
    for suite_hundredths, longest_case in zip(suite_times, per_suite_max_case, strict=True):
        if suite_hundredths + 1 < longest_case:
            return _refusal(
                path,
                f"suite time {_format_hundredths(suite_hundredths, 2)}s is shorter than "
                f"its longest testcase {_format_hundredths(longest_case, 2)}s; "
                "the times cannot come from one run",
            ), True
    if tests == 0:
        # Count reconciliation above passed trivially (0 == 0); an empty
        # report decides nothing and must not read as a clean suite.
        return _refusal(path, "declares 0 tests; an empty report is not a passing suite"), True
    if failures or errors:
        # A matched failure/error is a suite that decided against the
        # code, not a clean run: the plain line names only tests,
        # skipped and suite-sum, so exit 0 printed ``1 tests, 0 skipped``
        # over a failed case and CI/`make test` read a switched or
        # merged report as the passing suite's times.
        return _refusal(
            path,
            f"carries {failures} failure(s) and {errors} error(s); "
            "a failed report is not a passing suite",
        ), True
    if skipped == tests:
        # Every case skipped: the run did no work, so its times prove
        # nothing about the gate that supposedly passed. The full-suite
        # callers (`make test`, CI) set RECOVERAGE_REQUIRE_*=1, which
        # turns a missing tool into a failure rather than a skip, so a
        # passing run there cannot legitimately be all-skipped; a
        # partial skip still summarizes above. Name the reasons: the
        # refusal is the only line a reader of a green-turned-red leg
        # gets, and "all skipped" without them says the run was empty
        # but not what was missing (the tool, the FS, the documents).
        reasons = (
            "; ".join(
                f"{count}x {reason}"
                for reason, count in sorted(skip_reasons.items(), key=lambda kv: (-kv[1], kv[0]))
            )
            or "(no reason recorded)"
        )
        return _refusal(
            path,
            f"all {tests} test(s) skipped ({reasons}); "
            "a run that did no work is not a passing suite",
        ), True
    # Only the slowest ten rows are ever rendered (five in markdown), so
    # select them rather than sorting every case. ``nlargest`` is the
    # documented equivalent of ``sorted(cases, reverse=True)[:10]`` on
    # the (time, name) tuples, tie order included.
    slowest = heapq.nlargest(10, cases)
    if markdown:
        lines = [
            "### Suite time and skips",
            f"- suite time (sum of suites): {_format_hundredths(total_hundredths, 1)}s",
            (f"- tests: {tests}  failures: {failures}  errors: {errors}  skipped: {skipped}"),
            "- slowest tests:",
        ]
        lines.extend(
            f"  - {_format_hundredths(hundredths, 2)}s {name}" for hundredths, name in slowest[:5]
        )
        if skip_reasons:
            lines.append("- skips by reason:")
            lines.extend(
                f"  - {count}x {reason}"
                for reason, count in sorted(skip_reasons.items(), key=lambda kv: (-kv[1], kv[0]))
            )
        else:
            lines.append("- skips: none")
        return lines, False
    # The unit is a sum of suite times, named as a sum in both spellings:
    # with more than one suite it is neither the wall time (sequential
    # suites leave gaps the sum omits; parallel ones overlap the sum
    # double-counts) nor one suite's duration.
    suite_time = _format_hundredths(total_hundredths, 1)
    lines = [f"pytest: {tests} tests, {skipped} skipped, suite-sum {suite_time}s"]
    lines.extend(
        f"  {_format_hundredths(hundredths, 2):>6}s  {name}" for hundredths, name in slowest
    )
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
