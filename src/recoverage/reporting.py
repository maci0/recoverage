"""The coverage report in every spelling the CLI and the ops print.

``recoverage stats``, ``recoverage export``, ``recoverage check`` and the
``recoverage.coverage_*`` ops the backend dispatches are one report: the same
rows in the same order, the same escaping, the same verdict rule.  This module
holds that shape once.  It reads no file, no environment and no stream; it
takes the per-target statistics :func:`recoverage.server.section_stats`
returns and gives back rows, text or a verdict.

The table itself stays in ``cli`` because it is Rich markup, but it fills its
cells from :func:`section_row`, so a column added here reaches all four
surfaces instead of three.
"""

from __future__ import annotations

import enum
import json
import unicodedata
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from decimal import Decimal
from fractions import Fraction
from types import MappingProxyType
from typing import Any
lazy import csv
lazy import io
lazy import math

lazy from rebrew.utils import floor_pct

from recoverage.config import ConfigError

#: A gate threshold as exact as its caller spelled it: a float from the
#: CLI parser, an int/Decimal/Fraction from the ops/client
#: path.  _threshold_rational reads every member exactly, so callers
#: pass the value they hold instead of casting it to float (which
#: collapsed 57.500000000000000001 to 57.5 at the call site).
__all__ = [
    "CONTENT_TYPES",
    "CSV_HEADER",
    "EXPORT_FORMATS",
    "SECTION_COLUMNS",
    "ExportFormat",
    "GateOutcome",
    "MinCoverage",
    "Verdict",
    "VerdictStatus",
    "copy_json_value",
    "coverage_pct",
    "csv_row",
    "csv_safe",
    "csv_text",
    "gate",
    "grapheme_len",
    "json_text",
    "markdown_lines",
    "markdown_text",
    "md_safe",
    "pct_1dp",
    "render_export",
    "section_row",
    "section_verdict",
    "truncate_graphemes",
    "truncate_text",
]

MinCoverage = float | int | Decimal | Fraction

#: Per-section values the table, CSV and Markdown renders all print, in the
#: order they print them.  ONE list: `stats`, `export --format csv` and
#: `export --format md` are the same table in three spellings, and a key added
#: to one and forgotten in another renders a header and a body that disagree.
#: The table and the Markdown export head the verdict columns with the tokens
#: the dashboard prints (EXACT, RELOC, NEAR, STUB); the CSV keeps the JSON
#: keys, which are what a script joins on.  Every format lists the sections in
#: the order the coverage document does, which is the load order rebrew writes
#: and the order the dashboard's tabs follow, not alphabetical (which put .bss
#: first and the section carrying the work last).
SECTION_COLUMNS: tuple[str, ...] = (
    "size_bytes",
    "total_cells",
    "exact",
    "reloc",
    "near_match",
    "stub",
    "coverage_pct",
)

#: The CSV header: the per-target key, then the columns above.
CSV_HEADER: tuple[str, ...] = ("target", "section", *SECTION_COLUMNS)


class ExportFormat(enum.StrEnum):
    """The ``--format`` values ``recoverage export`` accepts.

    ONE definition for the CLI's option and the ops/export render path
    (``render_export``, ``CONTENT_TYPES``, the format gate in ``ops``):
    a second spelling of the same three words in ``cli`` drifted from
    this tuple by memory alone, so a format added to one surface was
    accepted there and refused — or rendered with no media type — on
    the other.  ``StrEnum`` keeps the served/wire spelling unchanged.
    """

    json = "json"
    csv = "csv"
    md = "md"


#: The formats ``recoverage export`` and the export op accept, in order.
#: Derived from :class:`ExportFormat` so the two cannot disagree; the
#: members themselves are the format words (a ``StrEnum`` member is its
#: string), so callers may pass either spelling.
EXPORT_FORMATS: tuple[ExportFormat, ...] = tuple(ExportFormat)

#: A ``MappingProxyType`` over a private copy: the ops worker reads a
#: format's media type per export on its own thread, and a bare dict in a
#: public name is shared mutable state any importer could rewrite.
CONTENT_TYPES: Mapping[str, str] = MappingProxyType(
    {
        "json": "application/json",
        "csv": "text/csv; charset=utf-8",
        "md": "text/markdown; charset=utf-8",
    }
)


def copy_json_value(value: Any) -> Any:
    """A fresh copy of a JSON-shaped value (dicts/lists recurse, scalars pass).

    Not a deepcopy: its memo machinery is machinery this copy does not
    need, and every value copied here is a plain container.  The copy
    recurses to whatever depth the value actually has rather than
    stopping at the levels a caller happens to hold today: a nested
    level left aliased to a module-level literal or a filed memo would
    let a caller mutate every later reader's copy.  Pinned against
    ``copy.deepcopy`` at ``tests/test_api.py``
    (``TestClispecCopyMatchesDeepcopy``).
    """
    if isinstance(value, dict):
        return {key: copy_json_value(item) for key, item in value.items()}
    if isinstance(value, list):
        return [copy_json_value(item) for item in value]
    return value


#: Leading characters spreadsheets (Excel, LibreOffice) interpret as formulas
#: or control sequences when a CSV cell starts with them. ``|`` opens a
#: command in Excel's DDE pipes and ``%`` percent-decoding feeds the same
#: parser on some builds, so both join the classic four (OWASP CWE-1236).
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "|", "%", "\t", "\r")

#: Leading characters a spreadsheet parser strips before deciding a cell is
#: a formula: the whitespace ``str.lstrip()`` removes with no argument
#: (every Unicode space separator, the C0 whitespace controls VT/FF/NEL,
#: and the line/paragraph separators), plus the byte-order mark and
#: zero-width space, which parsers skip invisibly.  ``" \t\r\n"`` was not
#: enough: a section named ``"\x0b=SUM(...)"`` (or NBSP/em-space/BOM
#: prefixed) reached the grid unguarded while ordinary whitespace
#: prefixes were caught.
_CSV_LEADING_STRIP = (
    " \t\r\n\v\f\x1c\x1d\x1e\x1f\x85\xa0\u1680"
    "\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a"
    "\u2028\u2029\u202f\u205f\u3000\ufeff\u200b"
)

#: Every rewrite :func:`md_safe` makes, in one table: the backslash and pipe
#: escapes plus the Markdown metacharacters a hostile target id or section
#: name could use to inject markup -- `[`, `]`, `(`, `)`, `<`, `>`, `` ` ``,
#: `*`, `_` and a leading-`#` heading marker -- and the line terminators a
#: Markdown reader breaks on and `str.splitlines` splits on, beyond the CR
#: and LF the table's own rows are made of.  A `[x](javascript:...)` or
#: `![x](https://evil/leak)` value rendered unescaped becomes a live link or
#: image in a Markdown viewer, and `<script>`/`<img onerror>` becomes raw
#: HTML where the viewer allows it; escaping the delimiters keeps the value
#: printable text.  The `#` arm is safe as a mid-cell escape (`\#` reads as a
#: literal `#`), so every `#` is escaped rather than only a leading one.
#: A section name or target id carrying U+2028 or U+2029 came from a
#: PE image, so it is a value a hostile sample plants, and it turns one table
#: row into two: the export renders ragged and the row after it reads as a
#: section that does not exist.  Folding them to a space is what the CR/LF
#: arms already do, and it keeps the value recognisable, which an escape
#: sequence would not.  One `str.translate` pass applies all of it: mapping
#: each source character independently is what the three sequential
#: `replace`/`translate` scans it replaces already computed, with no
#: intermediate string for a value holding `\\|` to be double-escaped through
#: (see :func:`md_safe`).
_MD_SAFE_TABLE = str.maketrans(
    {
        "\\": "\\\\",
        "|": "\\|",
        "[": "\\[",
        "]": "\\]",
        "(": "\\(",
        ")": "\\)",
        "<": "\\<",
        ">": "\\>",
        "`": "\\`",
        "*": "\\*",
        "_": "\\_",
        "#": "\\#",
        "\r": " ",
        "\n": " ",
        "\u2028": " ",
        "\u2029": " ",
    }
)

#: Markdown header and separator.  Figures right-aligned, the way the table
#: prints them, and the same column count as :data:`SECTION_COLUMNS` or the
#: table renders ragged.
_MD_HEADER = "| Section | Size | Cells | EXACT | RELOC | NEAR | STUB | Coverage |"
_MD_HEADER_VERIFIED = (
    _MD_HEADER.replace(" Coverage |", " Identified coverage |") + " Verified bytes | Verified % |"
)
_MD_SEPARATOR = "|---------|-----:|------:|------:|------:|-----:|-----:|---------:|"
_MD_SEPARATOR_VERIFIED = _MD_SEPARATOR + "---------------:|-----------:|"


def _jamo_class(char: str) -> str:
    """The Hangul Jamo class of *char* — ``L``, ``V`` or ``T`` — or ``""``.

    The syllable-forming ranges only: choseong (initials), jungseong
    (medial vowels) and jongseong (finals), extended classes included.
    """
    code = ord(char)
    if 0x1100 <= code <= 0x115F or 0xA960 <= code <= 0xA97C:
        return "L"
    if 0x1160 <= code <= 0x11A7 or 0xD7B0 <= code <= 0xD7C6:
        return "V"
    if 0x11A8 <= code <= 0x11FF or 0xD7CB <= code <= 0xD7FB:
        return "T"
    return ""


def _is_hangul_continuation(char: str, previous: str) -> bool:
    """Whether *char* continues the Hangul syllable *previous* opens.

    A medial vowel joins an initial or a medial; a final joins any jamo
    (Unicode's grapheme rules GB7/GB8).  An initial never continues.
    """
    if not previous:
        return False
    klass = _jamo_class(char)
    if klass == "V":
        return _jamo_class(previous) in ("L", "V")
    if klass == "T":
        return _jamo_class(previous) in ("L", "V", "T")
    return False


def truncate_text(value: str, limit: int) -> str:
    """*value* cut at *limit* code points, without splitting a grapheme cluster.

    ``value[:limit]`` counts code points, so a cap of 400 lands between the
    two Regional Indicators of a flag: a lone Regional Indicator renders as
    a letter, not a flag.  A trailing ZWJ joins nothing and is dropped with
    it.  A combining mark at the cut is not an orphan — its base is before
    it — so it stays.  One place, so a cap cannot be spelled two ways.
    """
    if limit < 0:
        return ""
    if len(value) <= limit:
        return value
    cut = value[:limit]
    idx = len(cut)
    while idx < len(value):
        char = value[idx]
        # ASCII first, ZWJ before it: no ASCII code point combines, is
        # Cf/Mn/Me/Mc, or is a skin-tone modifier, so the category and
        # combining lookups below cannot fire on one; the ZWJ arm is
        # tested first because it extends past the cut regardless of
        # what follows it.  The common case here is plain ASCII past
        # the cut, which this leaves after no unicodedata call.
        if idx > 0 and value[idx - 1] == "\u200d":
            idx += 1
            continue
        # CR LF is one grapheme cluster: a cut between them leaves a lone
        # CR, which a terminal (or a log line) reads as a line break of its
        # own.  Tested before the ASCII arm below, whose ``break`` would
        # otherwise end the walk on the LF.
        if char == "\n" and idx > 0 and value[idx - 1] == "\r":
            idx += 1
            continue
        # Indic conjunct (UAX 29 GB9c): a consonant after a virama joins
        # the cluster the virama hangs from, so a cut between them left a
        # dangling virama (a half-conjunct glyph) and the cluster count
        # charged two graphemes for one user-perceived character.  A
        # virama is a combining-class-9 mark (every Indic virama/halant
        # and Khmer coeng carries class 9); the consonant is approximated
        # by any letter, which over-joins only the ill-formed
        # virama-plus-Latin spelling — kept together rather than split.
        # Tested before the ASCII arm for the same reason CR LF is.
        if idx > 0 and unicodedata.combining(value[idx - 1]) == 9 and char.isalpha():
            idx += 1
            continue
        if ord(char) < 128:
            break
        category = unicodedata.category(char)
        if (
            unicodedata.combining(char)
            or category in ("Cf", "Mn", "Me", "Mc")
            or (category == "Sk" and "\U0001f3fb" <= char <= "\U0001f3ff")
            # Hangul Jamo: a syllable is an initial, a medial vowel and an
            # optional final, all category Lo with combining class zero, so
            # none of the arms above carries a vowel or final over the cut
            # and the orphaned jamo renders as an isolated glyph.  A medial
            # vowel continues an initial or a medial; a final continues any
            # jamo.  The ranges are the Jamo blocks' L/V/T classes
            # (U+1100-U+115F and U+A960-U+A97C are L, U+1160-U+11A7 and
            # U+D7B0-U+D7C6 are V, U+11A8-U+11FF and U+D7CB-U+D7FB are T).
            or _is_hangul_continuation(char, value[idx - 1] if idx else "")
        ):
            idx += 1
            continue
        break
    if idx > len(cut):
        cut = value[:idx]
    cut = cut.removesuffix("\u200d")
    trailing_ri = 0
    for char in reversed(cut):
        if 0x1F1E6 <= ord(char) <= 0x1F1FF:
            trailing_ri += 1
        else:
            break
    if trailing_ri % 2 == 1:
        cut = cut[:-1]
    return cut


def _continues_cluster(char: str, previous: str, trailing_ri: int) -> bool:
    """Whether *char* continues the cluster *previous* ends, per truncate."""
    if previous.endswith("\u200d"):
        return True
    # CR LF is one grapheme cluster (truncate_text's arm): an LF after a CR
    # continues it, so neither counting nor a grapheme cut splits the pair.
    # Checked before the ASCII arm, whose False would end the cluster at CR.
    if char == "\n" and previous.endswith("\r"):
        return True
    # Indic conjunct (truncate_text's arm): a letter after a virama
    # (combining class 9) continues the cluster, so the count charges
    # one grapheme for a conjunct.  Before the ASCII arm so a Latin
    # letter after a virama joins on both walks alike.
    if previous and unicodedata.combining(previous[-1]) == 9 and char.isalpha():
        return True
    if ord(char) < 128:
        return False
    category = unicodedata.category(char)
    return bool(
        unicodedata.combining(char)
        or category in ("Cf", "Mn", "Me", "Mc")
        or (category == "Sk" and "\U0001f3fb" <= char <= "\U0001f3ff")
        or (0x1F1E6 <= ord(char) <= 0x1F1FF and trailing_ri % 2 == 1)
        # Hangul Jamo (truncate_text's arm): a medial joins an initial or
        # medial, a final joins any jamo; an initial never continues.
        or (previous and _is_hangul_continuation(char, previous[-1]))
    )


def grapheme_len(value: str) -> int:
    """*value*'s cluster count, in the spelling :func:`truncate_text` cuts by.

    One walk over the same continuation rules truncate applies at its cut:
    a character joins the cluster before it after a ZWJ, when it combines
    (a combining class, or category Cf/Mn/Me/Mc), when it is a skin-tone
    modifier, when it is the second Regional Indicator of a flag, when it is
    the LF of a CR LF pair, when it is a Hangul medial/final jamo, or when
    it is a letter after an Indic virama (GB9c).
    Counting the clusters a term holds -- rather than comparing a
    code-point cut against it -- is what bounds a term by graphemes on
    both search surfaces: a decomposed term of 500 graphemes is 1000 code
    points, inside a 500-grapheme bound on either surface, however spelled.
    """
    count = 0
    trailing_ri = 0
    previous = ""
    for char in value:
        if not count or not _continues_cluster(char, previous, trailing_ri):
            count += 1
        trailing_ri = trailing_ri + 1 if 0x1F1E6 <= ord(char) <= 0x1F1FF else 0
        previous = char
    return count


def truncate_graphemes(value: str, limit: int) -> str:
    """*value* cut at *limit* graphemes, never splitting a cluster.

    The grapheme-counted twin of :func:`truncate_text`: the cut lands
    after the *limit*-th cluster, so a term of *limit* graphemes in any
    spelling passes whole and a longer one is cut to exactly *limit*
    clusters -- the same cut both search surfaces take, so a term one
    surface searches is the term the other searches.
    """
    if limit < 0:
        return ""
    idx = 0
    count = 0
    trailing_ri = 0
    previous = ""
    for char in value:
        if count and _continues_cluster(char, previous, trailing_ri):
            idx += 1
        elif count >= limit:
            break
        else:
            count += 1
            idx += 1
        trailing_ri = trailing_ri + 1 if 0x1F1E6 <= ord(char) <= 0x1F1FF else 0
        previous = char
    return value[:idx]


def coverage_pct(covered: int, total: int) -> float:
    """Floor byte coverage to two decimal places, capping finite overshoots."""
    if type(covered) is int and type(total) is int and covered <= total:
        return floor_pct(covered, total, 2)
    numerator = _threshold_rational(covered)
    denominator = _threshold_rational(total)
    if numerator is None or denominator is None or numerator <= 0 or denominator <= 0:
        return 0.0
    ratio = numerator / denominator
    if ratio > 1:
        # Preserve the overflow sentinel for ratios beyond float range.
        try:
            float(ratio * 100)
        except OverflowError:
            return 1000000.0
        return 100.0
    return floor_pct(ratio.numerator, ratio.denominator, 2)


def _floored_pct(value: Any, decimals: int) -> float:
    """*value* floored to *decimals* places, or 0.0 when it is not a number.

    Floors the exact rational the value's shortest repr names, not the
    binary float product: a similarity fraction is scaled by its caller
    (``0.29 * 100`` is 28.999999999999996 in binary) and ``floor_pct``
    reading that repr floored 29.0 to 28.9 on this side while the SPA,
    whose ``percent1`` adds a 1e-9 slack before flooring, showed 29.0%.
    The slack here is the same 1e-9 in scaled units, in rationals, so
    both surfaces floor the same figure the same way.  Ints, Decimals and
    Fractions are already exact and take the same floor.  A negative or
    non-finite value floors to 0.0, and a result past float range
    saturates at ``floor_pct``'s ``10**6``.
    """
    try:
        if type(value) is bool or value is None:
            return 0.0
        if type(value) is int:
            return floor_pct(value, 100, decimals)
        if type(value) is float:
            if not math.isfinite(value) or value <= 0:
                return 0.0
            # Fast lane for the public percent range: at ``value <= 10000``
            # with ``decimals <= 2`` and a short repr (at most two digits
            # past the point) the scaled binary product is within half an
            # ulp of the exact repr rational, under the same 1e-9 slack the
            # exact arm adds, so the binary floor is the exact floor.  A
            # longer repr can sit one decimal step below a floored
            # boundary by less than that slack lifts (``50.3999999999`` at
            # 1dp: exact ``503.999999999`` lifts to 504, the binary product
            # ``503.99999999899995`` does not), so it takes the repr arm
            # below, as does anything above the range
            # (``1234567890.1`` at 2dp floored a cent low).  Every caller
            # floored here is a percent (0..100, plus the ``10**6``
            # sentinel, which takes this lane or the repr arm to the same
            # figure).
            spelling = repr(value)
            # One partition per call: the fast lane reads the fractional
            # length from it and the exact arm below reuses its parts,
            # instead of partitioning the same spelling a second time.
            whole, dot, frac = spelling.partition(".") if "e" not in spelling else ("", "", "")
            scale = 10**decimals
            if value <= 10000.0 and decimals <= 2 and "e" not in spelling and len(frac) <= 2:
                return math.floor(value * scale + 1e-9) / scale
            # Exact integer fold of the repr spelling (the common case):
            # ``repr`` of a finite positive float without an exponent is
            # ``<digits>.<digits>``, so the rational it names is
            # ``int(whole+frac) / 10**len(frac)`` and the floored units
            # are one integer division, no Fraction built per call.
            # The floor is the same: with ``den = 10**k``,
            # ``floor(exact*scale + 1/10**9)`` is
            # ``(num*scale*10**9 + den) // (den*10**9)``.  An exponent
            # spelling (very small/large magnitudes) keeps the Fraction
            # arm below, whose answer this is proved equal to.  ``spelling``
            # is the one computed above, reused here rather than re-deriving it.
            if "e" not in spelling and "E" not in spelling:
                den = 10 ** len(frac) if dot else 1
                units = (int(whole + frac) * scale * 10**9 + den) // (den * 10**9)
                try:
                    return float(units) / scale
                except OverflowError:
                    return float(10**6)
            exact = Fraction(spelling)
        elif isinstance(value, Decimal):
            if not value.is_finite() or value <= 0:
                return 0.0
            exact = Fraction(value)
        elif isinstance(value, Fraction):
            if value <= 0:
                return 0.0
            exact = value
        else:
            return floor_pct(value, 100, decimals)
        scale = 10**decimals
        # One scaled value: ``exact * scale`` and the slack Fraction were
        # each built twice (numerator and denominator arms) per call.
        scaled = exact * scale + Fraction(1, 10**9)
        units = scaled.numerator // scaled.denominator
        try:
            return float(units) / scale
        except OverflowError:
            return float(10**6)
    except TypeError, ValueError, OverflowError:
        return 0.0


def pct_1dp(value: float) -> float:
    """*value* (a :func:`coverage_pct` figure) at 1dp, floored like it was.

    The narrow surfaces — `recoverage stats`, the Markdown export, the Potato
    map header — print one decimal, and formatting the 2dp value with
    ``%.1f`` rounded it back UP: 99.999% of 100_000 bytes floors to 99.99 and
    then printed as ``100.0%`` in all three, while ``check --min-coverage
    100`` failed the same section on the unrounded ratio.  Flooring once more
    is what keeps "one byte short of complete" from reading as complete in
    every surface that shows the number, which is why
    :func:`coverage_pct` floors at all.

    Takes the percentage, not the counts: the callers hold the 2dp figure
    :func:`coverage_pct` already produced, and a second division here would be
    a second rounding of the same ratio.  A value that is not a finite
    number (a hostile stats dict handed straight to this module) floors to
    0.0 instead of raising out of ``floor_pct``'s float conversion.
    """
    return _floored_pct(value, 1)


def _floor2(value: Any) -> float:
    """*value* as a percentage floored to 2dp, or 0.0 when it is not a number.

    ``floor_pct`` raises ``TypeError`` on a text value (``math.isfinite``
    refuses it) rather than answering 0.0, so a stats dict carrying a
    string where a percent belongs crashed the render instead of reading
    as no coverage.  Formatting the floored result with ``%.2f`` cannot
    round back up: the value it formats is already at 2dp.
    """
    return _floored_pct(value, 2)


def _byte_count(value: Any) -> int | None:
    """*value* as an exact byte count, or None when it is not one.

    Only an int, a finite float spelling a whole number (``50.0``, the
    JSON spelling of a count), a Decimal spelling a whole number, or a
    Fraction with denominator 1 is a byte count.  A bool is not (``True``
    counted as one byte), a fractional float is not (truncating ``50.9``
    to 50 decided a gate against a 50.9% threshold with both sides
    quoting 50.90%), and a non-finite float is not (``int(inf)`` raised
    out of the gate instead of answering a verdict).  The caller reads
    None as 0: no tracked bytes, which is the answer a section carrying
    no usable count gets everywhere else too.
    """
    if type(value) is int:
        return value
    if type(value) is float and math.isfinite(value) and value.is_integer():
        return int(value)
    if isinstance(value, Decimal):
        # denom==1 check via as_integer_ratio, which names the whole
        # Fractions (Decimal('50.0') -> (50, 1)) without rounding.
        if value.is_finite() and value.as_integer_ratio()[1] == 1:
            return int(value)
        return None
    if isinstance(value, Fraction):
        return value.numerator if value.denominator == 1 else None
    return None


def section_row(sec: Mapping[str, Any]) -> list[Any]:
    """One section's :data:`SECTION_COLUMNS` values, in that order.

    ``.get(..., 0)`` for every key, not a mix: a NULL section size is
    schema-legal (.bss carries one) and reaches the report as 0 from
    ``section_stats``, so a missing key and a zero-sized section read the
    same in every format.

    The fast arm reads the seven keys directly and the ``.get`` form above
    runs only when one is absent: a section this package builds carries
    every key, paid once per section in every export and stats table.
    (A local timing once suggested the direct reads were faster; no
    work-counter gate holds that figure, so it decides nothing -- the
    lane is kept for the simpler spelling, and
    ``tests/test_perf.py`` pins that the lane is actually taken.)
    A missing key is the hostile/partial spelling, and it takes the same
    fallback it always did. The fast arm is taken only for a plain
    ``dict``: a mapping subclass whose ``.get`` answers differently
    from ``__getitem__`` (an overridden ``__getitem__``, a
    ``defaultdict`` insert-on-read) must take the ``.get`` fallback
    even when every key is present, or the two arms would disagree on
    the same input. Testing ``get`` alone cannot see an overridden
    ``__getitem__``, so the type itself gates the lane.
    """
    if type(sec) is not dict:
        return [sec.get(field, 0) for field in SECTION_COLUMNS]
    try:
        return [
            sec["size_bytes"],
            sec["total_cells"],
            sec["exact"],
            sec["reloc"],
            sec["near_match"],
            sec["stub"],
            sec["coverage_pct"],
        ]
    except KeyError:
        return [sec.get(field, 0) for field in SECTION_COLUMNS]


def csv_safe(value: Any) -> Any:
    """Neutralize spreadsheet formula injection (CWE-1236) in exported cells.

    Target ids and section names originate in analyzed PE binaries, so a
    malicious sample can plant a section named ``=HYPERLINK(...)`` or
    ``@SUM(...)`` that Excel executes when the exported file is opened.
    Prefixing with an apostrophe forces text interpretation (the standard
    OWASP mitigation); a non-string cell (the numbers the rows carry) passes
    through untouched.  A string that merely looks numeric is prefixed like any
    other, because ``-`` and ``+`` are formula prefixes too.
    """
    if isinstance(value, str):
        if value.startswith(_CSV_FORMULA_PREFIXES):
            return f"'{value}"
        # Exact-zero skip: lstrip+slicing the whole cell is wasted when
        # its first character cannot, after stripping only whitespace,
        # become a formula prefix. The stripped re-check only matters when
        # the value starts with the whitespace `lstrip` would remove: for
        # every other spelling the stripped first character is the first
        # character the `startswith` above already cleared, so the scan is
        # a second pass over the cell (and an allocation) that cannot
        # change the answer.
        if value[:1] in _CSV_LEADING_STRIP and value.lstrip(_CSV_LEADING_STRIP)[:1] in (
            "=",
            "+",
            "-",
            "@",
            "|",
            "%",
        ):
            return f"'{value}"
    return value


def csv_row(target: str, section: str, sec: Mapping[str, Any]) -> list[Any]:
    """One CSV row: the target, the section, then its :func:`section_row`."""
    return [csv_safe(target), csv_safe(section), *section_row(sec)]


def md_safe(value: str) -> str:
    """*value* as one Markdown table cell: markup metacharacters escaped, line breaks folded.

    One `translate` pass over :data:`_MD_SAFE_TABLE`, so a value holding `\\|`
    becomes `\\\\\\|` in a single scan: escaping the backslash first and then
    the pipe would re-read the inserted backslash on the next scan.  The
    metacharacter set (``[]()<>` ``* _ #``) is what stops a hostile target id
    or section name becoming a link, image, heading or raw-HTML element in a
    Markdown viewer instead of printed text.
    """
    return value.translate(_MD_SAFE_TABLE)


def markdown_lines(stats: Iterable[Mapping[str, Any]]) -> Iterator[str]:
    """The Markdown table, target by target, one line per row.

    Blank line between targets, never before the first one, so a redirected
    file does not start with an empty line.
    """
    for index, data in enumerate(stats):
        if index:
            yield ""
        yield f"## {md_safe(data['target'])}\n"
        with_verified = any("verified_bytes" in sec for sec in data["sections"].values())
        yield _MD_HEADER_VERIFIED if with_verified else _MD_HEADER
        yield _MD_SEPARATOR_VERIFIED if with_verified else _MD_SEPARATOR
        for sec_name, sec in data["sections"].items():
            size, cells, exact, reloc, near_match, stub, coverage_pct = section_row(sec)
            # Fold every count through ``_byte_count`` like the verified arm
            # below: a hostile stats dict handed straight to this module
            # (the fuzz campaign's ``_report_stats``) carried ``nan``/``inf``
            # spellings into ``nan B``/``inf B`` cells no parser reads as a
            # number, a string or None raised out of the ``:,`` format, and
            # ``True`` printed as ``1``.  A count that is not an exact byte
            # count reads as 0, the missing-key answer ``section_row``
            # already gives; every finite int a real section carries is
            # unchanged.
            size = _byte_count(size) or 0
            cells = _byte_count(cells) or 0
            exact = _byte_count(exact) or 0
            reloc = _byte_count(reloc) or 0
            near_match = _byte_count(near_match) or 0
            stub = _byte_count(stub) or 0
            line = (
                f"| {md_safe(sec_name)}"
                f" | {size:,} B | {cells:,}"
                f" | {exact:,} | {reloc:,} | {near_match:,}"
                f" | {stub:,} | {pct_1dp(coverage_pct):.1f}% |"
            )
            if with_verified:
                # Floor the verified percent to 2dp like every other percent
                # this module prints: the producer's value is already floored
                # there, but formatting a raw 99.999 with %.2f rounds it UP
                # to 100.00% beside an identified figure that floors — and a
                # non-finite or text value reads as 0.00% instead of raising
                # or printing `inf%`/`nan%` into the export.
                verified_bytes = _byte_count(sec.get("verified_bytes", 0))
                line += (
                    f" {verified_bytes if verified_bytes is not None else 0:,} |"
                    f" {_floor2(sec.get('verified_pct', 0)):.2f}% |"
                )
            yield line


def markdown_text(stats: Iterable[Mapping[str, Any]]) -> str:
    """The whole Markdown document, ending in one newline per line."""
    # ``"\n".join`` over the lines, not a per-line ``line + "\n"``
    # generator: the generator allocated one string per line on top of
    # the join's own.  The trailing newline is unconditional, so an
    # empty document joins to ``""`` and still ends in one, as before.
    return "\n".join(markdown_lines(stats)) + "\n"


def csv_text(stats: Iterable[Mapping[str, Any]]) -> str:
    """The whole CSV document, rows ending in a bare ``\\n``.

    A fixed ``\\n`` rather than ``os.linesep``: the output is a byte stream
    that is diffed in replay and from one host to another, and a host-dependent
    row ending makes the same export differ on Windows and POSIX.  The CLI
    stream that writes *this* text switches stdout's translation off so the
    single ``\\n`` is written exactly once.
    """
    items = list(stats)
    with_verified = any(
        "verified_bytes" in sec for data in items for sec in data["sections"].values()
    )
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(
        (*CSV_HEADER, "coverage_metric", "verified_bytes", "verified_pct")
        if with_verified
        else CSV_HEADER
    )
    for data in items:
        for sec_name, sec in data["sections"].items():
            row = csv_row(data["target"], sec_name, sec)
            # ``csv_row`` carries the raw figure (``section_row`` is shared
            # with the Markdown render and the module's other readers), but
            # the CSV cell is the one surface that spells a non-finite
            # percent ``inf``/``nan``: JSON refuses it (``allow_nan=False``)
            # and Markdown floors it through ``pct_1dp`` to 0.0.  Floor the
            # cell the same way, so a hostile stats dict reads as no
            # coverage here instead of a token no downstream parser takes
            # as a number.  A finite figure at 2dp (every ``coverage_pct``
            # product) is unchanged by the floor.
            row[-1] = _floor2(row[-1])
            # The count cells fold through ``_byte_count`` like Markdown
            # and the verified arm below: a raw ``nan``/``inf``/``True``/
            # fractional/string count reached the file as a token no
            # numeric parser takes back, beside a percent cell this same
            # function already folds.  Finite ints are unchanged.
            for index in range(2, len(row) - 1):
                row[index] = _byte_count(row[index]) or 0
            if with_verified:
                # The Markdown arm collapses a non-int verified count to
                # 0 through ``_byte_count``; the raw value here wrote
                # ``inf``/``True`` into a numeric column (and a leading
                # ``=``/``@`` string reached the file as a formula).
                verified_bytes = _byte_count(sec.get("verified_bytes", 0))
                row.extend(
                    (
                        "identified",
                        verified_bytes if verified_bytes is not None else 0,
                        _floor2(sec.get("verified_pct", 0)),
                    )
                )
            writer.writerow(row)
    return buffer.getvalue()


def json_text(stats: Iterable[Mapping[str, Any]]) -> str:
    """The JSON export body: the items envelope a piped ``export`` writes.

    ``allow_nan=False``: JSON has no spelling for a non-finite float, and
    ``json.dumps`` writes the ``NaN``/``Infinity`` tokens anyway, which no
    parser outside Python accepts, so one such figure in a stats dict
    turned the whole export into a body its reader rejects outright.
    Refusing here fails the export loud instead of shipping a document
    that parses only here.  (The wire path reads the same values through
    ``server._plain``, which nulls them; an export file is joined on by
    scripts, so a missing number must not pose as a null count.)
    """
    items = list(stats)
    return (
        json.dumps({"items": items, "total": len(items)}, separators=(",", ":"), allow_nan=False)
        + "\n"
    )


def render_export(output_format: str, stats: Iterable[Mapping[str, Any]]) -> str:
    """*stats* rendered in *output_format*: the body a redirected export writes.

    Validated before *stats* is touched, and passed through untouched: the
    three renderers materialise a list themselves (``csv_text`` /
    ``json_text`` must, ``markdown_lines`` streams), so materialising here
    too was a second list of every target for the call that needs it least.
    """
    if output_format == "json":
        return json_text(stats)
    if output_format == "csv":
        return csv_text(stats)
    if output_format == "md":
        return markdown_text(stats)
    raise ConfigError(f"unknown export format: {output_format}")


class VerdictStatus(enum.StrEnum):
    """One section's gate outcome word, and the closed set every switch on it reads.

    A ``StrEnum`` so the served spelling is unchanged: ``document()``
    still serialises ``"PASS"`` / ``"FAIL"`` / ``"SKIP"``, ``cli`` still
    prints the word, and ``_VERDICT_COLORS`` still keys on it.  What it
    buys is that the set is one definition beside the only three
    constructors that produce it, instead of three literals each site
    had to agree on by memory: a fourth outcome added at one site would
    KeyError the colour map and silently pass the two string compares
    that read the others.  ``__members__`` is every spelling a document
    or the terminal can carry, pinned beside the constructors.
    """

    PASS = "PASS"  # noqa: S105  # a verdict word, not a credential
    FAIL = "FAIL"
    SKIP = "SKIP"


@dataclass(frozen=True)
class Verdict:
    """One section's gate outcome: the document row and the human line."""

    target: str
    section: str
    status: VerdictStatus
    # Frozen at construction (see ``__post_init__``): a frozen dataclass
    # over a bare dict still shares a mutable mapping every reader of
    # ``document()`` on another thread could rewrite.
    extras: Mapping[str, Any]
    human: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "extras", MappingProxyType(dict(self.extras)))

    def document(self) -> dict[str, Any]:
        """The JSON object ``check --json`` lists under ``results``."""
        return {
            "target": self.target,
            "section": self.section,
            "status": self.status,
            **self.extras,
        }


@dataclass(frozen=True)
class GateOutcome:
    """Every verdict of one gate run, and why it passed or did not.

    *reason* is set when nothing could be compared, which is a failure the
    caller reports rather than a verdict; *passed* is false then.
    """

    passed: bool
    min_coverage: MinCoverage
    verdicts: tuple[Verdict, ...]
    checked: int
    compared: int
    skipped_targets: tuple[str, ...]
    reason: str | None

    def document(self) -> dict[str, Any]:
        """The JSON object ``check --json`` prints."""
        return {
            "passed": self.passed,
            "min_coverage": self.min_coverage,
            "results": [verdict.document() for verdict in self.verdicts],
        }


def _threshold_rational(min_coverage: Any) -> Fraction | None:
    """*min_coverage* as the exact rational its decimal spelling names, or None.

    A float reads through ``repr`` — the shortest text that round-trips
    it — so the CLI's ``57.5`` is recovered as 115/2 rather than the
    binary value ``23/40*100`` undershoots.  An int, a Decimal and a
    Fraction are already exact rationals (``Fraction(Decimal)`` has no
    binary step), so a Fraction threshold at the exact boundary met
    rather than failing with no rational spelling.  Anything else (a
    bool, a string, a non-finite float) has no such rational:
    ``math.isfinite`` raises ``TypeError`` on text and
    ``Decimal(repr(True))`` raises ``InvalidOperation``, so both used
    to crash the gate instead of answering a verdict.  ``bool`` is
    excluded first: it is an ``int`` subclass whose ``Fraction(True)``
    would otherwise read as a 1% threshold.
    """
    if type(min_coverage) is bool:
        return None
    if isinstance(min_coverage, Fraction):
        return min_coverage
    if type(min_coverage) is int:
        return Fraction(min_coverage)
    if isinstance(min_coverage, Decimal):
        return Fraction(min_coverage) if min_coverage.is_finite() else None
    if type(min_coverage) is float:
        return Fraction(repr(min_coverage)) if math.isfinite(min_coverage) else None
    return None


def _threshold_text(threshold: Fraction) -> tuple[str, int | None]:
    """*threshold* spelled for a verdict line, and the places it needs.

    Exact at 2dp, the familiar two-place spelling; finer places quote the
    exact decimal instead of a ``%.2f`` rounding that could name a figure
    on the other side of the shown coverage, and report how many places
    that spelling used so the coverage figure can be quoted to the same
    precision (see ``section_verdict``).  Past twenty places (a subnormal
    float's exact decimal) the 2dp spelling stands in, since no typed
    threshold carries more.
    """
    scaled = threshold * 100
    if scaled.denominator == 1:
        cents = scaled.numerator
        sign = "-" if cents < 0 else ""
        cents = abs(cents)
        return f"{sign}{cents // 100}.{cents % 100:02d}", 2
    sign = "-" if threshold < 0 else ""
    numerator = abs(threshold.numerator)
    denominator = threshold.denominator
    places = 0
    power = 1
    while power % denominator != 0:
        places += 1
        if places > 20:
            # Finer than any typed threshold (a subnormal float's exact
            # decimal runs to 324 places): the 2dp spelling is the honest
            # precision left, and a verdict at that distance decides on
            # figures indistinguishable at the precision anyone quotes.
            # Truncate toward zero, as the positive arm's floor does: a
            # floor here spelled -5e-324 as -0.01 beside +5e-324 at 0.00,
            # a hundredth of a point the threshold never carried.
            cents = abs(scaled.numerator) // scaled.denominator
            sign = "-" if threshold < 0 and cents else ""
            # A positive sub-0.01 threshold truncates to 0 cents AND
            # would read "0.00% < 0.00%" FAIL in section_verdict (the
            # shown coverage floors to the same 2 places).  Spell it
            # in scientific notation -- the float's own ``repr`` shape
            # -- rather than a 324-place decimal.  ``places`` stays 2:
            # the shown coverage keeps its 2dp figure, so only the
            # threshold side carries the finer spelling.
            if threshold > 0 and cents == 0:
                # Exact decimal digits: grow until the denominator
                # divides the scaled numerator (the terminating
                # place this arm's loop was seeking).  The reduced
                # numerator alone shortens the mantissa
                # (``3.238327648331624e-26``): 3/2*10**25 reduced.
                # A denominator carrying a prime factor other than 2/5
                # (``Fraction(1, 3)``) never divides a power of ten, so
                # that loop never ends: the 2dp spelling stands in for
                # it, as it does past twenty places above.  Every
                # threshold ``_threshold_rational`` shapes (an int, a
                # Decimal, a float's repr) terminates, so this is the
                # guard for a direct caller, not a reachable gate input.
                reduced = denominator
                while reduced % 2 == 0:
                    reduced //= 2
                while reduced % 5 == 0:
                    reduced //= 5
                if reduced != 1:
                    return f"{sign}{cents // 100}.{cents % 100:02d}", 2
                scaled_digits = numerator
                places = 0
                power = 1
                while power % denominator != 0:
                    places += 1
                    power *= 10
                digits = str(scaled_digits * (power // denominator)).rstrip("0")
                exponent = len(digits) - 1 - places
                rest = digits[1:].rstrip("0")
                mantissa = digits[0] + (f".{rest}" if rest else "")
                return f"{mantissa}e{exponent}", 2
            return f"{sign}{cents // 100}.{cents % 100:02d}", 2
        power *= 10
    digits = str(numerator * (power // denominator)).rjust(places + 1, "0")
    whole, fraction = digits[:-places], digits[-places:].rstrip("0")
    if not fraction:
        return f"{sign}{whole}.00", 2
    return f"{sign}{whole}.{fraction}", len(fraction)


def _floored_at(covered: int, total: int, places: int) -> str:
    """*covered* of *total* as a percent floored to *places*, in integers."""
    units = covered * 100 * 10**places // total
    if places == 0:
        # ``digits[:-0]`` is empty and ``digits[-0:]`` is the whole string,
        # so the generic spelling below would drop the integer part (1 of 2
        # at 0 places reads ``.50``).  ``_threshold_text`` never reports 0
        # today (its floor is 2), but the helper's contract is any places.
        return f"{units}"
    digits = str(abs(units)).rjust(places + 1, "0")
    sign = "-" if units < 0 else ""
    return f"{sign}{digits[:-places]}.{digits[-places:]}"


def _meets_threshold(covered: int, total: int, threshold: Fraction | None) -> bool:
    """True when *covered* of *total* meets *threshold* percent, exactly.

    Cross-multiplied in rationals: ``covered*100 >= threshold*total``,
    never through a binary float.  A total of 0 has no ratio and meets
    nothing, and a threshold with no rational spelling meets nothing.
    """
    return (
        total > 0
        and threshold is not None
        and covered * 100 * threshold.denominator >= threshold.numerator * total
    )


def _coverage_meets(covered: int, total: int, min_coverage: MinCoverage) -> bool:
    """True when *covered* of *total* meets *min_coverage* percent, exactly.

    Float division first loses the verdict on the exact boundary: 23 of 40
    is 57.5% in decimal, but ``23/40*100`` is 57.49999999999999 in binary and
    ``pct < 57.5`` fails a gate the section meets exactly.  Cross-multiply in
    rationals instead: meet is ``covered*100 >= min_coverage*total`` with
    :func:`_threshold_rational` reading the threshold, so the comparison
    never passes through a binary float.  A total of 0 has no ratio and
    meets nothing, and a threshold with no rational spelling (NaN, a
    string, a bool) meets nothing either.
    """
    if total <= 0:
        return False
    return _meets_threshold(covered, total, _threshold_rational(min_coverage))


def section_verdict(
    untracked: bool,
    section_requested: bool,
    min_coverage: MinCoverage,
    *,
    target: str,
    section: str,
    covered: int,
    total: int,
    _threshold: Fraction | None = None,
    _threshold_ready: bool = False,
    _threshold_spelling: str | None = None,
    _threshold_places: int | None = None,
) -> Verdict:
    """Classify one section against the gate.

    The gate decides on the exact integer ratio of *covered*/*total* (comparing
    the 2dp display value section_stats stores lets 99.9997% pass a
    --min-coverage 100 gate, and a float ratio loses the exact
    boundary).  The quoted value is the same
    floored-to-2dp percentage /stats serves (coverage_pct), so a
    verdict never quotes a number the dashboard does not, and a FAIL line
    cannot read "coverage 100.00% < 100.00%".

    Sections whose cells are all "none" carry no coverage signal — the grid
    only records match states in .text — so they must not fail the gate.
    An explicitly requested untracked section still fails: the user asked to
    gate something that is not being recorded.

    A negative count is likewise no signal, whoever classified the
    section: ``covered``/``total`` below zero has no ratio, and comparing
    it quoted "coverage 0.00% < 0.00%" (or a PASS against a negative
    threshold) instead of the untracked arms below.
    """
    if total <= 0 or covered < 0:
        untracked = True
    if untracked and section_requested:
        return Verdict(
            target,
            section,
            VerdictStatus.FAIL,
            {"reason": "no tracked cells; coverage is not recorded for this section"},
            "has no tracked cells; coverage is not recorded for this section",
        )
    if untracked:
        return Verdict(
            target,
            section,
            VerdictStatus.SKIP,
            {"reason": "no tracked cells; coverage is not recorded"},
            "has no tracked cells; coverage is not recorded",
        )
    # Compare the unrounded ratio, print it floored to 2dp (see docstring):
    # the value is floored, so 99.9997% cannot be quoted as 100.00% beside a
    # FAIL verdict that just compared it against 100.00%.  The decided
    # comparison and the quoted figure are the one function of the counts
    # (_coverage_meets, coverage_pct).
    shown = coverage_pct(covered, total)
    if _threshold_ready:
        meets = _meets_threshold(covered, total, _threshold)
    else:
        meets = _coverage_meets(covered, total, min_coverage)
    # The quoted threshold is the threshold as given — never floored like
    # the coverage figure, and never rounded to 2dp either: ``%.2f`` on
    # 57.579 prints 57.58 beside a floored 57.57 the section meets, and on
    # 57.565 prints 57.56 beside a floored 57.56 it misses, so either
    # verdict read as its own negation.  A threshold exact at 2dp keeps
    # the ``50.00`` spelling beside the 2dp coverage figure; one carrying
    # more places quotes its exact decimal (a float/Decimal/int
    # threshold's rational always has a finite decimal expansion) and the
    # coverage figure widens to the same places, floored — at 2dp the
    # floored figure sits below any finer threshold it meets, which is
    # the same contradiction with the sides swapped.  A threshold with
    # no rational spelling (NaN/inf/text) quotes as its own text so the
    # line still names what was compared instead of posing as 0.00%, and
    # one past float range (an int of 10**400) quotes digit for digit
    # the same way.  A caller that hoists the threshold spelling for the
    # whole run (``gate``) passes it in; the coverage figure still widens
    # beside a finer-than-2dp threshold.
    threshold = _threshold if _threshold_ready else _threshold_rational(min_coverage)
    if _threshold_spelling is not None:
        threshold_text = _threshold_spelling
        if threshold is not None:
            # ``gate`` hoists both spellings for the whole run; recomputing
            # ``_threshold_text`` here re-spelled the same threshold once
            # per section (its ``places`` only widens the shown figure).
            places = (
                _threshold_places
                if _threshold_places is not None
                else _threshold_text(threshold)[1]
            )
            shown_text = (
                _floored_at(covered, total, places)
                if places is not None and places > 2
                else f"{shown:.2f}"
            )
        else:
            shown_text = f"{shown:.2f}"
    elif threshold is None:
        threshold_text, shown_text = str(min_coverage), f"{shown:.2f}"
    else:
        threshold_text, places = _threshold_text(threshold)
        shown_text = (
            _floored_at(covered, total, places)
            if places is not None and places > 2
            else f"{shown:.2f}"
        )
    if not meets:
        return Verdict(
            target,
            section,
            VerdictStatus.FAIL,
            {"coverage_pct": shown},
            f"coverage {shown_text}% < {threshold_text}%",
        )
    return Verdict(
        target,
        section,
        VerdictStatus.PASS,
        {"coverage_pct": shown},
        f"coverage {shown_text}% >= {threshold_text}%",
    )


def gate(
    stats: Iterable[tuple[str, Mapping[str, Any]]],
    *,
    min_coverage: MinCoverage,
    section: str | None = None,
    covered_key: str = "covered_bytes",
    zero_is_untracked: bool = True,
) -> GateOutcome:
    """Compare each target's sections with *min_coverage*.

    *stats* pairs each target name with the ``section_stats`` result for it,
    in the order the caller wants the verdicts printed.  A target without
    *section* is listed in ``skipped_targets`` and the run FAILs: it was
    asked to gate that section and never reached the work, so a sibling
    target meeting the threshold must not decide the verdict alone.
    """
    failed = False
    checked = 0
    compared = 0
    verdicts: list[Verdict] = []
    skipped: list[str] = []
    # One threshold rational for the whole run: _coverage_meets used to
    # rebuild it (Fraction(repr(...))) once per section.  Its quoted
    # spelling is hoisted with it for the same reason: the exact-decimal
    # spelling per section answered the same text every time.
    threshold = _threshold_rational(min_coverage)
    if threshold is not None:
        threshold_text, threshold_places = _threshold_text(threshold)
    else:
        threshold_text, threshold_places = str(min_coverage), None
    for target, data in stats:
        sections = data["sections"]
        if section:
            # The join is on NFC composition, as ``server.section_key`` spells
            # it for the API and Potato: a section name arrives from a
            # document spelling one way and from a query, a CLI flag or an
            # ops request spelling the NFD way (what a macOS-side tool
            # writes), and byte equality then skipped the target whole —
            # an unrequested section reads as a skip, ahead of the verdict
            # the named one earned.  Case stays significant, as there.
            # The stored spelling keys the verdict, so the document's own
            # name is what the reply prints.
            # ASCII section names (every PE section) are NFC fixed points,
            # so the per-name normalize runs only on the non-ASCII arm the
            # join exists for -- the same spelling server.section_key uses.
            wanted = section if section.isascii() else unicodedata.normalize("NFC", section)
            stored = next(
                (
                    name
                    for name in sections
                    if name == wanted
                    or (not name.isascii() and unicodedata.normalize("NFC", name) == wanted)
                ),
                None,
            )
            if stored is None:
                skipped.append(target)
                continue
            sections = {stored: sections[stored]}

        for sec_name, sec in sections.items():
            checked += 1
            # A count that is not an exact byte count (see _byte_count)
            # reads as 0 — no tracked bytes — rather than raising out of
            # the comparison or truncating silently: `sec.get(...) or 0`
            # passed a string, a fractional float and a bool straight to
            # `<=`, `/` and `int()`, each of which answered differently
            # (crash, truncation, one byte).  A negative count likewise
            # carries no coverage signal.  ``total_bytes`` is read under
            # its own key whatever ``covered_key`` gates on (the verified
            # metric's denominator is the section's total).
            covered = _byte_count(sec.get(covered_key)) or 0
            total_bytes = _byte_count(sec.get("total_bytes")) or 0
            if covered > total_bytes:
                # A count pair no document can produce: covered bytes are
                # a subset of the section's bytes, so covered <= total.
                # Unchecked, 150/100 quoted "150.00%" and passed a 100%
                # gate — a corrupt count deciding a verdict no real
                # section can earn.  Read it as no tracked bytes, the
                # same answer a non-count gets above: an untracked
                # section, which FAILs when explicitly requested and
                # otherwise leaves ``compared`` at the sections that do
                # carry a signal (and a run of nothing but such pairs
                # fails with no tracked sections rather than passing).
                covered = 0
            # A negative count carries no coverage signal in EITHER mode:
            # the total is the denominator the verdict divides by, so a
            # negative total must read untracked even when covered > 0
            # (5 of -100 quoted "coverage 0.00% < 0.00%" at a 0 threshold),
            # and a negative covered count must not be compared against a
            # negative threshold in the verified metric (``zero_is_untracked``
            # False keys untracked on the total alone).
            untracked = (
                covered <= 0 or total_bytes <= 0
                if zero_is_untracked
                else total_bytes <= 0 or covered < 0
            )
            if not untracked:
                compared += 1
            # The verdict compares and quotes from the counts in integers
            # (_meets_threshold, coverage_pct), so this loop computes no
            # ``covered / total_bytes * 100`` per section — a division
            # whose only readers were an OverflowError fallback for
            # counts wider than a float.
            verdict = section_verdict(
                untracked,
                bool(section),
                min_coverage,
                target=target,
                section=sec_name,
                covered=covered,
                total=total_bytes,
                _threshold=threshold,
                _threshold_ready=True,
                _threshold_spelling=threshold_text,
                _threshold_places=threshold_places,
            )
            if verdict.status == VerdictStatus.FAIL:
                failed = True
            verdicts.append(verdict)

    reason: str | None = None
    if skipped:
        # A target that lacks the requested section never reached the
        # compared work.  ``checked == 0`` below already refuses a run
        # where every target lacks it; a mixed run must refuse too,
        # or the targets that do carry the section decide a pass the
        # skipped ones never earned.  The reason keeps the nothing-
        # matched spelling only when nothing was checked at all; a
        # mixed run checked some sections, and saying so is the refusal.
        failed = True
        reason = (
            "no sections matched; nothing was checked"
            if checked == 0
            else "a target has no section; nothing was checked for it"
        )
    elif checked == 0:
        reason = "no sections matched; nothing was checked"
    elif compared == 0 and not failed:
        # Every section was skipped as untracked and nothing failed — a
        # project with no recorded coverage must not pass vacuously.  An
        # explicit --section on an untracked section already produced a FAIL
        # verdict above; that verdict must reach the caller instead of being
        # replaced by this generic error.
        reason = "no tracked sections; nothing was checked"
    return GateOutcome(
        passed=not failed and reason is None,
        min_coverage=min_coverage,
        verdicts=tuple(verdicts),
        checked=checked,
        compared=compared,
        skipped_targets=tuple(skipped),
        reason=reason,
    )
