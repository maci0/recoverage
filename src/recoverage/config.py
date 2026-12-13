"""Runtime configuration for ``recoverage serve``, read from ``RECOVERAGE_*``.

The environment supplies the DEFAULTS for the serve flags; a flag passed on
the command line always wins.  Reading them here — one module, one lookup per
setting — keeps deployment settings out of argv, so a systemd unit or a
container spec states them in the environment and nothing has to parse ``ps``
output to learn how the server was started.

Two rules make a misconfigured deployment loud instead of surprising:

* every value is validated (and converted) at startup, before the listener
  binds, so a typo is a clear error rather than a socket or auth failure
  minutes later.  :func:`validate_bind` is the shared floor the CLI's ``--bind``
  calls too, because the flag and the variable are one setting;
* an unrecognised ``RECOVERAGE_*`` name is an error too, because a misspelled
  variable is otherwise indistinguishable from an unset one and silently
  leaves a default in place.

``RECOVERAGE_TOKEN`` is the only secret read here.  It is never echoed in an
error, a log line, or the startup banner, and setting it in the environment
keeps the token out of the process listing that ``--token`` would expose it to.
"""

from __future__ import annotations

import logging
import os
import re
import threading
from collections.abc import Mapping, Sequence
from ipaddress import IPv6Address, ip_address
from pathlib import Path, PurePath
from stat import S_ISDIR as _S_ISDIR
from types import MappingProxyType
from typing import Final

__all__ = [
    "DEFAULT_BIND",
    "DEFAULT_CLIENT_TIMEOUT_SECONDS",
    "DEFAULT_LOG_LEVEL",
    "DEFAULT_MAX_CONNECTIONS",
    "DEFAULT_MAX_DB_AGE_HOURS",
    "DEFAULT_PORT",
    "ENV_PREFIX",
    "KNOWN_VARS",
    "LOG_LEVELS",
    "MAX_CLIENT_TIMEOUT_SECONDS",
    "MAX_JSON_DEPTH",
    "MAX_MAX_CONNECTIONS",
    "MAX_PORT",
    "MIN_CLIENT_TIMEOUT_SECONDS",
    "MIN_PORT",
    "ConfigError",
    "RecoError",
    "active_config",
    "allow_remote",
    "bind",
    "bind_names_every_interface",
    "check_snapshot_override",
    "check_unknown_vars",
    "client_timeout",
    "cors",
    "cors_origins",
    "json_depth_exceeds",
    "log_level",
    "max_connections",
    "parse_ascii_int",
    "parse_log_level",
    "port",
    "snapshot_override",
    "strip_sign",
    "token",
    "validate_bind",
    "validate_token",
]

#: Deepest JSON container nesting a request may carry.  ``json.loads``
#: nests one stack frame per ``{``/``[``, so a body under the byte cap can
#: still nest past the interpreter's recursion limit and surface as
#: ``RecursionError`` (or, at depths the scanner survives, allocate a
#: structure tens of megabytes deep for a refusal).  Valid bodies nest a
#: handful of containers; the bound sits well under where the scanner
#: itself fails, and is refused before the decoder allocates anything.
MAX_JSON_DEPTH: Final = 256

#: One JSON string (escape-aware) or one bracket: the tokeniser
#: :func:`json_depth_exceeds` scans with, at C speed.
_JSON_STRING_RE: Final = re.compile(rb'"(?:\\.|[^"\\])*"|[{}\[\]]')


def json_depth_exceeds(raw: bytes) -> bool:
    """Whether *raw* nests more than :data:`MAX_JSON_DEPTH` containers.

    A linear scan tracking bracket depth outside string literals, stopping
    the moment the bound is crossed, so the common shallow body pays one
    tokeniser pass and the hostile deep body is refused after
    ``MAX_JSON_DEPTH`` opens rather than after the whole nesting is walked
    and allocated by the decoder.

    The tokeniser pass is preceded by a C-speed necessary-condition
    prefilter: depth can never exceed the total number of opens in the
    body, so a body opening at most ``MAX_JSON_DEPTH`` containers --
    brackets inside string literals included, which only overcounts --
    cannot nest past the bound and answers False without tokenising.
    Every real caller is such a body (a batch lookup opens two containers
    for up to 500 VAs; an ops envelope and a backup manifest likewise),
    and tokenising one once cost far more than the ``json.loads`` the
    guard exists to protect (a local micro-timing put the tokeniser at
    ~250 us against ~6 us for two ``bytes.count`` memchr passes; no gate
    holds either figure and they decide nothing -- the prefilter stands
    because the skip is provably answer-preserving, pinned by
    ``TestJsonDepthGuard`` in ``tests/test_fuzz.py``).  A body past the
    prefilter (a hostile deep body,
    a sibling-heavy shallow one, or brackets planted inside a string)
    takes the exact scan below unchanged, so the answer is identical on
    every input; the prefilter only ever skips work the scan would prove
    shallow anyway.
    """
    if raw.count(123) + raw.count(91) <= MAX_JSON_DEPTH:  # { [
        return False
    depth = 0
    for match in _JSON_STRING_RE.finditer(raw):
        # The token's first byte says which arm it is: ``"`` opens a string
        # (skipped whole by the regex), ``{``/``[`` open, ``}``/``]`` close.
        # Reading it at the match offset avoids materialising the matched
        # bytes for every string token (the common token in a body) only to
        # compare the whole slice against two one-byte sets.  A token is
        # never empty, so the offset always names its first byte.  The two
        # equality arms (not the ``in {123, 91}`` set PLR1714 would merge
        # them into) keep the bracket test to compares alone on this
        # per-token path: the set spelling was a frozenset constant load
        # plus a hash probe per bracket, both arms one compare each.
        first = raw[match.start()]
        if first == 34:  # "
            continue
        if first == 123 or first == 91:  # noqa: PLR1714  # { [ -- equality arms, see below
            depth += 1
            if depth > MAX_JSON_DEPTH:
                return True
        elif depth:
            depth -= 1
    return False


#: Prefix every configuration variable carries.  Namespaced so a stray
#: environment variable cannot be mistaken for one of ours.
ENV_PREFIX: Final = "RECOVERAGE_"

#: Every variable this module reads, or that another tool in this repository
#: reads under the same prefix.  Anything else under the prefix is a
#: misspelling and is rejected by :func:`check_unknown_vars`.
#:
#: The knobs that belong to a TOOL rather than to `serve` are listed for one
#: reason: without them an operator who exported one could not run any command
#: until the shell was cleaned up, and the refusal would read as a typo rather
#: than as the tool the name belongs to.  They are:
#:
#: * the two fuzz knobs, read by the test suite (``tests/test_fuzz.py``, the
#:   `fuzz` make target);
#: * the ``RECOVERAGE_REQUIRE_*`` knobs, read by the test harness
#:   (``tests/conftest.py``, ``tests/test_clispec.py``, ``tests/test_documents.py``,
#:   ``tests/test_playwright.py``) so a gate run refuses a skip instead of
#:   reporting it green. ``make test``/``make test-one``/``make test-browser``
#:   and the CI test job export them in the same shell a developer then runs
#:   ``recoverage`` from, so an unregistered name refused every command as a
#:   misspelling until the shell was cleared;
#: * ``RECOVERAGE_DEV_API``, the origin ``web/vite.config.ts`` proxies
#:   ``/api``, ``/files``, ``/src``, ``/original`` and ``/highlight.js`` to in
#:   the frontend dev loop (``make web-dev``; CONTRIBUTING.md documents it
#:   beside the loop);
#: * ``RECOVERAGE_BACKUP_DIR``, read by ``recoverage.backup.backup_dir_from_env``
#:   and by nothing else (``recoverage backup`` is a tool command, not a
#:   server setting);
#: * the ``RECOVERAGE_OPS_*`` names ``recoverage ops serve`` reads (token,
#:   host, port, workspace, allowed hosts, concurrency, filestore) and
#:   ``RECOVERAGE_OTLP_ENDPOINT``, read by the same command for its OTLP
#:   telemetry sink. None is read by ``serve``.
#:
#: None of them is read by anything ``serve`` resolves; they change nothing it
#: does, so a reader of this set must not take membership for one of them being
#: a server setting.
KNOWN_VARS: Final[frozenset[str]] = frozenset(
    {
        "RECOVERAGE_ALLOW_REMOTE",
        "RECOVERAGE_BACKUP_DIR",
        "RECOVERAGE_BIND",
        "RECOVERAGE_CLIENT_TIMEOUT",
        "RECOVERAGE_CORS",
        "RECOVERAGE_CORS_ORIGIN",
        "RECOVERAGE_SNAPSHOTS",
        "RECOVERAGE_DEV_API",
        "RECOVERAGE_FUZZ_ITERATIONS",
        "RECOVERAGE_FUZZ_SEED",
        "RECOVERAGE_LOG_LEVEL",
        "RECOVERAGE_MAX_CONNECTIONS",
        "RECOVERAGE_OPS_ALLOWED_HOSTS",
        "RECOVERAGE_OPS_CONCURRENCY",
        "RECOVERAGE_OPS_FILESTORE",
        "RECOVERAGE_OPS_HOST",
        "RECOVERAGE_OPS_PORT",
        "RECOVERAGE_OPS_TOKEN",
        "RECOVERAGE_OPS_WORKSPACE",
        "RECOVERAGE_OTLP_ENDPOINT",
        "RECOVERAGE_PORT",
        "RECOVERAGE_REQUIRE_BUN",
        "RECOVERAGE_REQUIRE_CAPSTONE",
        "RECOVERAGE_REQUIRE_CASE_SENSITIVE_FS",
        "RECOVERAGE_REQUIRE_CONTRACT",
        "RECOVERAGE_REQUIRE_DB",
        "RECOVERAGE_REQUIRE_NODE",
        "RECOVERAGE_REQUIRE_PLAYWRIGHT",
        "RECOVERAGE_REQUIRE_TIDY",
        "RECOVERAGE_TOKEN",
    }
)

#: The known names as one sorted spelling for the refusal message, built
#: once beside :data:`KNOWN_VARS`: ``check_unknown_vars`` re-sorted the set
#: on every refused run, for text that never changes after import.
_KNOWN_VARS_SPELLING: Final[str] = ", ".join(sorted(KNOWN_VARS))


# Command-line defaults, the single definition the environment defaults and
# the CLI --help strings share: each of those renders its default from the
# constant rather than restating it, so a change here cannot leave the help
# text advertising a default the server no longer uses.
DEFAULT_PORT: Final = 8001
DEFAULT_BIND: Final = "127.0.0.1"

#: Log level the server runs at.  INFO, not DEBUG: the operational lines a
#: deployment needs (start, regen, database) without the per-request chatter
#: DEBUG adds.
DEFAULT_LOG_LEVEL: Final = logging.INFO

#: Level names accepted from the environment, and the values they resolve to.
#: Read from the stdlib's own table rather than restated here, so the accepted
#: spellings are exactly the ones ``logging.getLevelNamesMapping`` understands.
#: A ``MappingProxyType`` over a private copy: ``parse_log_level`` runs on
#: request threads, and a bare dict in a public name is shared mutable
#: state any importer (or thread) could rewrite to invent a level the
#: stdlib never named.
LOG_LEVELS: Final[Mapping[str, int]] = MappingProxyType(dict(logging.getLevelNamesMapping()))

#: The accepted spellings re-rendered as one sorted list, and the accepted
#: numbers as a frozenset for the numeric arm: both were rebuilt
#: (``sorted`` and ``set(LOG_LEVELS.values())``) on every
#: :func:`parse_log_level` call, including every refused value, for text
#: that never changes after import.  Hoisted once here beside the table
#: they spell.
_LOG_LEVEL_NAMES: Final[str] = ", ".join(sorted(LOG_LEVELS))
_LOG_LEVEL_VALUES: Final[frozenset[int]] = frozenset(LOG_LEVELS.values())
_LOG_LEVEL_NUMBERS: Final[str] = ", ".join(str(level) for level in sorted(_LOG_LEVEL_VALUES))

#: A port of 0 asks the OS for an ephemeral port; both bounds are the ones
#: socket.bind() enforces, checked here so a bad value is a startup error.
MIN_PORT: Final = 0
MAX_PORT: Final = 65535

#: Concurrent client connections the listener admits, and the per-connection
#: socket deadline.  Both are deployment-sized quantities, not properties of
#: the dashboard: the same binary serves one developer on a laptop and a team
#: behind a reverse proxy on a container with a 512 MiB limit, and each of
#: those admits a different number of connections and wants a different stall
#: deadline.  The deadline is a per-socket-operation bound, not a budget for a
#: connection's life (see ``client_timeout``), and its floor is a slow-but-live
#: reader that cannot absorb a large payload inside one operation.
MIN_CLIENT_TIMEOUT_SECONDS: Final = 16
MAX_CLIENT_TIMEOUT_SECONDS: Final = 24 * 60 * 60
DEFAULT_CLIENT_TIMEOUT_SECONDS: Final = 120

#: The default admission cap.  Generous next to what a real client needs (a
#: browser tab holds one, a page loading assets and polling holds a handful,
#: and every open /api/events stream holds one for its whole life) and low
#: enough that a flood of stalled peers is refused rather than spawning a
#: thread per accept until the process cannot make one.
DEFAULT_MAX_CONNECTIONS: Final = 128

#: An upper bound on the admission cap, so a typo reads as a rejection rather
#: than as a server that admits four billion connections and is killed by the
#: first flood.  It bounds nothing real: a thread costs stack and a
#: descriptor, so a cap past this is a typo, not a deployment.
MAX_MAX_CONNECTIONS: Final = 65_536

#: How old the newest coverage document may be before `/api/health` calls the
#: database stale, in hours.
#:
#: This dashboard exists to show coverage that moves with new builds, so
#: "the data is days old" is the one fault every other signal stays quiet
#: through: the documents parse, every route answers 200, the caches hit, no
#: counter moves, and no request is slow.  A regen that stopped running days
#: ago is invisible on all four.  Judging the mtime is what turns that into
#: something a probe can alert on.
#:
#: Hours rather than seconds because the build cadence belongs to a rebrew
#: project, not to this package: a firmware image is rebuilt on demand, not on
#: a timer, so a minute-scale default would call every quiet minute degraded.
#: A day is the "nobody rebuilt this in a working day" signal, and it is short
#: enough to catch that before a release is cut on week-old figures.
DEFAULT_MAX_DB_AGE_HOURS: Final = 24

_TRUE_VALUES: Final[frozenset[str]] = frozenset({"1", "true", "yes", "on"})
_FALSE_VALUES: Final[frozenset[str]] = frozenset({"0", "false", "no", "off"})
#: The boolean spellings as one sorted list for the refusal message, built
#: once beside the tables it spells: ``_bool_var`` rebuilt it (a union plus
#: a sort) on every refused value, for text that never changes after import.
_BOOL_SPELLINGS: Final[str] = ", ".join(sorted(_TRUE_VALUES | _FALSE_VALUES))

#: An integer setting is an ASCII decimal run with an optional sign, optional
#: surrounding ASCII whitespace.  ``int()`` alone is not that test: it reads any
#: Unicode decimal digit, so a fullwidth or Arabic-Indic one in a deployment
#: variable resolves to a number instead of reporting the mistake.  ``int()``
#: also accepts ``1_0``, and a run of digits past CPython's conversion limit
#: raises ValueError from the limit rather than from the parse.
_ASCII_INT: Final = re.compile(r"\A[+-]?[0-9]+\Z")

#: The ASCII whitespace run every numeric/boolean setting trims at its
#: edges.  ``str.strip()`` with no argument trims every code point Unicode
#: calls whitespace, so ``RECOVERAGE_PORT`` spelled with a non-breaking or
#: em space around the digits was accepted by the environment reader while
#: the ``--port`` flag (which goes straight to :func:`parse_ascii_int`)
#: refused the same spelling: one setting, two answers, decided by which
#: source carried it.  Trimming only ASCII keeps the forgiving ASCII-space
#: padding both readers already took and refuses the Unicode padding the
#: flag reader never did.  ``server.strip_ascii_whitespace`` is the same
#: run for request text; it lives one level up, so the spelling is repeated
#: here rather than imported down.
_ASCII_SPACE: Final = " \t\n\r\f\v"


def strip_ascii_whitespace(text: str) -> str:
    """*text* without its leading and trailing ASCII spaces.

    The trim every setting parse reads through: the ASCII run above,
    never ``str.strip()``'s Unicode set, for the reason that constant
    records.
    """
    return text.strip(_ASCII_SPACE)


#: The decimal digits as a membership set for the non-decimal arm of
#: :func:`parse_ascii_int`, the one arm whose test is per-character; the
#: decimal and hex arms read ``isascii`` + ``isdigit``/``isalnum`` in C.
_ASCII_DIGIT_SET: Final = frozenset("0123456789")


def strip_sign(text: str) -> tuple[int, str]:
    """Split a leading ``+``/``-`` off *text*: the sign, and the rest."""
    if text[:1] == "-":
        return -1, text[1:]
    if text[:1] == "+":
        return 1, text[1:]
    return 1, text


def parse_ascii_int(text: str, base: int = 10) -> int:
    """*text* as an integer in *base* with ASCII digits, else :class:`ConfigError`
    (a ``ValueError``).

    The one integer parse for every request-supplied number: ``?size=``,
    ``?offset=``, ``?limit=``, the batch VA list, and Potato Mode's ``?page=``
    and ``?idx=``.  ``int(text, base)`` is not that check on its own: it takes
    digits from the whole Unicode Nd set plus the ``_`` separator, so a
    request could name a byte count, a page or a VA in a spelling the endpoint
    never documented and that no other surface accepts.  Callers already turn
    :class:`ValueError` into their own 400 or their own default, so the reason
    never reaches the client as one shape.
    """
    # ``str.isdigit`` alone would take the Unicode Nd set; ``isascii``
    # restricts it to ASCII, where the Nd digits are exactly 0-9, and
    # both tests run in C, so the per-character membership scan the set
    # form paid is gone while the accepted spellings are unchanged.
    # Hex has no such C test: the membership scan stays, over the same
    # set, so mixed-case spellings still parse and nothing wider does.
    if base == 10:
        if text and text.isascii() and text.isdigit():
            # ``int()`` refuses a run past its digit limit (4300 by
            # default) however many leading zeros it carries, so a
            # zero-padded spelling of a small count raised the
            # conversion's own error while its hex twin parsed: the
            # same number answered differently per base.  Strip the
            # padding first; a value still past the limit raises
            # there as before, which every caller reads as ValueError.
            digits = text.lstrip("0")
            return int(digits) if digits else 0
        raise ConfigError(f"not an ASCII base-{base} integer: {text!r}")
    # Only a non-decimal base reaches here. The hex set for base 16 and
    # the digit set for every other base keep the accepted spellings
    # exactly as they were: a base past 10 other than 16 still rejects
    # its letters at the guard, and a digit the base cannot carry
    # still falls through to ``int``'s own refusal below.
    if base == 16:
        # C-speed lane with the same accepted set as the membership scan
        # below: ``isascii`` + ``isalnum`` (both C) excludes the sign,
        # whitespace, ``_`` and every non-ASCII digit that ``int``
        # would otherwise take, and ``int`` itself then refuses any
        # letter past ``f``.  The one spelling ``int`` accepts that
        # ``isalnum`` does not exclude is a ``0x``/``0X`` prefix at the
        # very start (no sign or whitespace survives ``isalnum``, and
        # ``int`` takes the prefix only there -- ``00x1`` and ``1x2``
        # both fail ``int`` itself), so two character tests at the head
        # close that hole with the same accepted set the two whole-
        # string scans did, at no per-character cost on the batch-VA
        # path (500 VAs per request).  Every other ``x``/``X`` spelling
        # still falls through to ``int``'s refusal below.
        if (
            text
            and text.isascii()
            and text.isalnum()
            and not (text[:1] == "0" and text[1:2] in ("x", "X"))
        ):
            # Strip leading zeros first, as the decimal arm does: the
            # hex arm is exempt from the digit limit only for its
            # significant digits, so a zero-padded VA past 4300 digits
            # raised where the decimal twin parsed.
            digits = text.lstrip("0")
            if not digits:
                return 0
            try:
                return int(digits, 16)
            except ValueError:
                pass
        raise ConfigError(f"not an ASCII base-{base} integer: {text!r}")
    if not text or any(c not in _ASCII_DIGIT_SET for c in text):
        raise ConfigError(f"not an ASCII base-{base} integer: {text!r}")
    return int(text, base)


#: C0 controls, DEL and C1 controls.  A request header, a query value and a
#: cookie are latin-1 over the wire, so no carrier can spell any of them, and a
#: setting that holds one could never be presented.  Spelled as one compiled
#: class so the scan runs in C over the whole value instead of a Python
#: ``ord`` per character.
_CONTROL_CHAR_RE: Final = re.compile(r"[\x00-\x1f\x7f-\x9f]")

#: Characters no IPv4 literal and no hostname can carry, so a value holding one
#: is a mistyped or misquoted address rather than an unresolvable one.  The
#: floor :func:`validate_bind` draws; see its docstring for why it is
#: structural and not a resolver call.  Each one escapes or terminates the
#: authority of the URL spelling such a value is usually pasted from, which is
#: where an address carrying one came from.
#:
#: The percent sign is NOT in this set and never could be: it is the scope
#: delimiter of a link-local IPv6 literal (``fe80::1`` with a zone), which
#: :meth:`ipaddress.IPv6Address` parses and the resolver answers, so refusing
#: it would refuse a real binding on a host with no other route to that
#: network.  :func:`validate_bind` therefore checks the percent sign on its
#: own, and only on the values this set does not already cover.
#:
#: The shell metacharacters are in this set for the Windows browser opener
#: (``cli.open_browser`` launches ``cmd /c start`` with the dashboard URL
#: built from this value): a ``&``, ``%`` or ``"`` in the host would be
#: interpreted by ``cmd``, not by the URL parser, so a bind value carrying
#: one executed a second command.  No hostname or address carries any of
#: them either, so refusing them costs no real binding.
_NOT_IN_AN_ADDRESS: Final = frozenset("@\\/?#\"&|<>^`' \t;()[]{}!$*~")


class RecoError(Exception):
    """Base for all recoverage errors.

    A consumer can catch ``RecoError`` to handle any failure the package
    raises without enumerating each subclass. Subclasses whose pre-RecoError
    builtin base was documented keep it (``ConfigError`` is a ``ValueError``;
    the regen, backup, disassembly and missing-asset errors are
    ``RuntimeError``\\ s), so existing ``except ValueError``/``except
    RuntimeError`` handlers keep working for those. ``OpsError`` and
    ``RequestBodyError`` never had a builtin base and have none.
    """


class ConfigError(RecoError, ValueError):
    """An unset or invalid ``RECOVERAGE_*`` value.

    Carries only the variable name and, for non-secret settings, the value it
    could not use.  The message is printed verbatim to stderr by the CLI, so
    it must never interpolate a secret.
    """


def _raw(name: str) -> str | None:
    """Raw value of *name*, or None when unset.

    An empty string is a SET value, not an unset one: ``RECOVERAGE_TOKEN=``
    turns auth off on purpose, while ``RECOVERAGE_PORT=`` is a mistake the
    caller must hear about rather than have silently defaulted.
    """
    return os.environ.get(name)


def _as_int(name: str, raw: str) -> int:
    """*raw* as an integer, or a ConfigError naming *name*."""
    text = strip_ascii_whitespace(raw)
    message = f"{name}: {raw!r} is not an integer"
    if not _ASCII_INT.match(text):
        raise ConfigError(message)
    # Strip zero padding before ``int()``: CPython refuses a run past
    # its digit limit (4300 by default) however many zeros lead it, so
    # a padded spelling of an in-range value ("0"*5000 + "8001") was
    # refused as "not an integer" while ``parse_ascii_int`` on the
    # request path accepted the same number.  The ASCII trim above
    # already removed surrounding whitespace; the sign stays. Leading
    # zeros are padding, not significant digits, so strip the padding
    # after the sign and both surfaces agree on one number; a value
    # still past the limit raises there and is refused as before.
    sign, digits = strip_sign(text)
    digits = digits.lstrip("0") or "0"
    try:
        return sign * int(digits)
    except ValueError:  # more significant digits than CPython's int() accepts
        raise ConfigError(message) from None


#: Characters no carrier can spell faithfully that ``str.isspace`` does not
#: name: U+FEFF (ZERO WIDTH NO-BREAK SPACE; ``str.strip`` removes it, so a
#: trailing one is a lockout waiting to happen) and its zero-width kin.  A
#: header reaches the gate latin-1 decoded, so a non-ASCII token's UTF-8
#: bytes arrive as separate characters and the byte comparison never meets
#: it; a token is ASCII or it is a lockout over some carrier.  Spelled as a
#: compiled class like ``_CONTROL_CHAR_RE`` above, so the scan runs in C over
#: the whole value instead of a Python membership test per character: the
#: class is exactly these five code points, so it answers the predicate the
#: frozenset spelled.
_HIDDEN_WHITESPACE_RE: Final = re.compile("[\ufeff\u200b\u200c\u200d\u2060]")

#: Whitespace or a control character: the first refusal arm of
#: ``validate_bind`` and ``validate_token``.  ``\s`` on a ``str`` pattern
#: matches exactly the code points ``str.isspace`` names (verified over
#: every scalar value), so this class answers ``any(ch.isspace()) or
#: _CONTROL_CHAR_RE.search`` in one C scan instead of two passes, the first
#: of them Python-level per character.
_WHITESPACE_OR_CONTROL_RE: Final = re.compile(r"[\s\x00-\x08\x0e-\x1f\x7f-\x9f]")


def _carries_hidden_whitespace(value: str) -> bool:
    """True if *value* holds a character no carrier can spell faithfully."""
    return _HIDDEN_WHITESPACE_RE.search(value) is not None


def _carries_whitespace_or_control(value: str) -> bool:
    """True if *value* holds whitespace or a C0/DEL/C1 control character."""
    return _WHITESPACE_OR_CONTROL_RE.search(value) is not None


def path_setting_error(raw: str) -> str | None:
    """Why *raw* cannot name a path setting's directory, or None when it can.

    The one blank/padded refusal every path spelling shares (the snapshots
    override, the backup directory and the backup ``--to`` flag), so the
    three cannot drift apart the way hand copies did.  Blank is ``""``, an
    all-whitespace run, or an all-invisible run: ``str.strip()`` removes
    the Unicode whitespace set but not the invisible set
    (:data:`_HIDDEN_WHITESPACE_RE` — a BOM-prefixed unit file spells the
    path ``"\\ufeff/srv/exports"``), so keyed on ``strip()`` alone that
    spelling named a relative directory no operator meant and read as a
    healthy empty dashboard, while a token or bind address carrying the
    same edge was refused outright.  Padded is the mirror arm: a leading
    or trailing character either trim removes — or an invisible edge,
    which a trim would leave standing as part of the name.  An invisible
    character in the INTERIOR stays a legal (if odd) directory name; only
    the edges are judged, exactly as the whitespace arm has always judged
    only the edges.

    Returns ``"empty"`` or ``"padded"``; the caller spells its own error,
    because the three surfaces name the variable, the flag and the remedy
    differently.
    """
    # Two passes over the two sets reach the fixpoint (``" \\ufeff/x"`` is
    # padded under either set alone and blank only under their union), and
    # the padded verdict is then simply "the union trim moved it".
    trimmed = raw.strip().strip("\ufeff\u200b\u200c\u200d\u2060").strip()
    if not trimmed:
        return "empty"
    if trimmed != raw:
        return "padded"
    return None


def _int_var(name: str, default: int) -> int:
    raw = _raw(name)
    if raw is None:
        return default
    return _as_int(name, raw)


def _str_var(name: str, default: str) -> str:
    raw = _raw(name)
    if raw is None:
        return default
    if not raw:
        raise ConfigError(f"{name}: set but empty (unset it, or give it a value)")
    return raw


def _bool_var(name: str) -> bool:
    raw = _raw(name)
    if raw is None:
        return False
    lowered = strip_ascii_whitespace(raw).lower()
    if lowered in _TRUE_VALUES:
        return True
    if lowered in _FALSE_VALUES:
        return False
    raise ConfigError(f"{name}: {raw!r} is not a boolean (use one of: {_BOOL_SPELLINGS})")


def port() -> int:
    """HTTP port to listen on."""
    value = _int_var("RECOVERAGE_PORT", DEFAULT_PORT)
    if not MIN_PORT <= value <= MAX_PORT:
        raise ConfigError(f"RECOVERAGE_PORT: {value} is not in the range {MIN_PORT}-{MAX_PORT}")
    return value


def max_connections() -> int:
    """Concurrent client connections the listener admits.

    One thread and one descriptor per admitted connection, so this is the
    process's largest single cost and the one an operator most often has to
    change: a container with a small memory limit needs a lower cap than a
    workstation, and a team sharing one dashboard needs a higher one than the
    default.  A cap of 0 would refuse every connection including the first, so
    the floor is 1.
    """
    value = _int_var("RECOVERAGE_MAX_CONNECTIONS", DEFAULT_MAX_CONNECTIONS)
    if not 1 <= value <= MAX_MAX_CONNECTIONS:
        raise ConfigError(
            f"RECOVERAGE_MAX_CONNECTIONS: {value} is not in the range 1-{MAX_MAX_CONNECTIONS}"
        )
    return value


def client_timeout() -> int:
    """Per-connection socket deadline, in seconds.

    Bounds how LONG one handler thread lives on a half-open peer.

    The floor is not a relationship to the SSE heartbeat.  A socket timeout
    is PER OPERATION, not a budget for the connection's life, and an idle
    ``/api/events`` stream blocks on its event queue rather than on the
    socket, so the heartbeat interval never enters it: a deadline under the
    15s heartbeat still serves the stream for as long as the client reads
    (verified against the real handler stack).  A configured value cannot
    reach that case, since this reader's floor is 16s; the test drives the
    handler stack with the deadline set below the floor.  What a deadline too
    low does
    cost is a slow client: a response the peer cannot absorb in that window
    is cut mid-body, and a wedged SSE reader's queue is drained into a
    socket that will not take it.  So the floor is "long enough to write a
    large payload to a slow-but-live reader", and nothing about live reload
    depends on it.

    """
    value = _int_var("RECOVERAGE_CLIENT_TIMEOUT", DEFAULT_CLIENT_TIMEOUT_SECONDS)
    if not MIN_CLIENT_TIMEOUT_SECONDS <= value <= MAX_CLIENT_TIMEOUT_SECONDS:
        raise ConfigError(
            f"RECOVERAGE_CLIENT_TIMEOUT: {value} is not in the range "
            f"{MIN_CLIENT_TIMEOUT_SECONDS}-{MAX_CLIENT_TIMEOUT_SECONDS} seconds"
        )
    return value


def validate_bind(value: str, name: str = "RECOVERAGE_BIND") -> str:
    """Return *value* when it is an address the resolver can answer, else raise.

    The one binding setting with no format to convert still has a floor: an
    address carrying whitespace or a control character, or one written as
    ``host:port``, resolves to nothing.  Without this the mistake survives
    validation and the startup banner, and surfaces from
    ``socket.getaddrinfo`` inside the listener, after the DB watcher, the
    cache warmup and the browser opener have already started, with a message
    that blames a port already in use.

    An IPv6 literal keeps its colons; only a ``:`` outside one is a port the
    caller should have passed to ``--port``/``RECOVERAGE_PORT`` instead.
    *name* is the spelling the error quotes, so the flag path names the flag
    and the environment path names the variable.

    A character no address can carry is the same kind of mistake, and the same
    place to catch it.  It is a FLOOR, not a resolution: the address is never
    looked up here, because a host whose resolver has not come up yet (a
    container started before its DNS, a laptop off the network) is a normal
    state, and refusing it would turn a deployment that works minutes later
    into a startup error.  So the check is structural — every character in
    :data:`_NOT_IN_AN_ADDRESS` is one no IPv4 literal and no hostname holds,
    ``%`` is one only a link-local IPv6 literal may carry,
    and what is left the resolver answers or it does not, in the listener's
    own words.

    Without the floor, an interface spec a systemd unit can carry (``0.0.0.0``
    followed by the percent sign and the interface name) passed here and failed
    inside ``socket.bind()`` as ``gaierror``, which `serve`'s ``OSError``
    handler reports as "is another instance already running?" — the wrong
    variable and the wrong remedy, after the DB watcher, the cache warmup and
    the browser opener have already started.
    """
    if not value:
        raise ConfigError(f"{name}: set but empty (unset it, or give it an address)")
    if _carries_whitespace_or_control(value):
        raise ConfigError(
            f"{name}: {value!r} is not an interface address "
            "(it carries whitespace or a control character; quote it in the unit file)"
        )
    if _carries_hidden_whitespace(value):
        raise ConfigError(
            f"{name}: {value!r} is not an interface address "
            "(it carries an invisible character no resolver can answer; "
            "quote it in the unit file)"
        )
    if ":" in value:
        try:
            IPv6Address(value)
        except ValueError:
            raise ConfigError(
                f"{name}: {value!r} is not an interface address "
                "(drop the port; it belongs to RECOVERAGE_PORT/--port)"
            ) from None
    elif "%" in value:
        # An IPv6 literal keeps its percent sign (a link-local zone, which
        # :class:`IPv6Address` above accepted); anywhere else it is an
        # interface spec — ``0.0.0.0%eth0`` — or the escaped tail of a URL
        # pasted whole into the unit file. Neither is a name getaddrinfo
        # answers.
        raise ConfigError(
            f"{name}: {value!r} is not an interface address (it carries a "
            "percent sign outside an IPv6 literal, where it is a zone id; give "
            "the interface address or its name)"
        )
    carried = sorted(set(value) & _NOT_IN_AN_ADDRESS)
    if carried:
        raise ConfigError(
            f"{name}: {value!r} is not an interface address (it carries "
            + ", ".join(repr(ch) for ch in carried)
            + ", which no address or hostname can hold; give the interface address or its name)"
        )
    return value


def bind() -> str:
    """Interface to bind to."""
    return validate_bind(_str_var("RECOVERAGE_BIND", DEFAULT_BIND))


def bind_names_every_interface(bind: str) -> bool:
    """True when *bind* is the unspecified address, so it holds every interface.

    :func:`ip_address` answers it by VALUE, which is the only question here:
    neither the all-interfaces IPv4 literal nor the all-interfaces IPv6 one is
    a destination a URL can name or a browser can be sent to, so a consumer
    that needs a connectable address (the browser opener and the opener's
    probe) asks rather than compares against a second hand-written table of
    literals that can drift from this module's own reader.

    A HOSTNAME is answered False, which is the safe answer: whether a name
    resolves to the unspecified address is not something this process can know
    without resolving it, and a URL spelled with the name is at least something
    a browser will try.
    """
    try:
        ip = ip_address(bind)
    except ValueError:
        return False
    return bool(ip.is_unspecified)


def allow_remote() -> bool:
    """Whether the operator acknowledged a network-exposed API."""
    return _bool_var("RECOVERAGE_ALLOW_REMOTE")


#: Characters a dashboard token cannot hold: a cookie value ends at `;` and
#: excludes `"` `,` `\\` (RFC 6265 4.1.1), and `+ & # %` change a `?token=`
#: query value pasted into a share link.
_SHARE_LINK_BREAKERS: Final = frozenset('";,\\+&#%')

#: Shortest accepted bearer token, dashboard and ops alike.  The failed-token
#: throttle still compares every guess, so the token's length bounds guessing.
MIN_TOKEN_BYTES: Final = 32


def validate_token(
    value: str | None, name: str = "RECOVERAGE_TOKEN", *, share_link: bool = True
) -> str | None:
    """Return *value* when a client could actually present it, else raise.

    *share_link* is False for a token that only ever travels in an
    ``Authorization`` header (the ops token); the dashboard token also rides
    the ``?token=`` share link and the ``recoverage_token`` cookie, so it may
    not hold :data:`_SHARE_LINK_BREAKERS`.

    The one secret read here, so the error names the problem and never the
    value: a token that cannot travel is still a token in the operator's
    configuration file, and the message is printed verbatim to stderr.

    An empty value is untouched: it is the documented "auth off" spelling, and
    :func:`token` turns it into "no token" rather than into a gate nothing can
    pass.

    Everything else is refused, because the gate compares the extracted
    credential for byte equality (``server._auth_token_matches``) and every
    carrier arrives stripped:

    * leading or trailing whitespace (``RECOVERAGE_TOKEN="$(cat token_file)"``
      on a file with a trailing space, a paste into a unit file) survives this
      check and is matched against a header the HTTP parser has already
      trimmed, so the server comes up reporting ``token=set`` and answers 401
      to every reader including the operator's own browser;
    * an interior space, tab, newline or control character is the same lockout,
      and a C0/DEL/C1 byte additionally cannot appear in a header at all.

    Both configurations start a server that no client can authenticate to, and
    the only clue is a 401 in a browser.  Refusing them at startup is the same
    rule the CORS allowlist and the bind address already follow.
    """
    if value is None or not value:
        return value
    if value != value.strip():
        raise ConfigError(
            f"{name}: leading or trailing whitespace; a request header is trimmed "
            "before it is compared, so no client could present this value"
        )
    # Fast lane for the spelling every valid token has: ASCII printable
    # without a space implies none of the three scans below can fire --
    # ``isascii`` excludes the hidden/non-ASCII arm outright, and on ASCII
    # every ``\s`` code point except the literal space (and every C0/DEL
    # control) is non-printable, so ``isprintable`` plus the space test
    # covers the whitespace/control arm.  Verified over code points
    # 0..255 against the three predicates.  Anything else takes the
    # scans unchanged, so the refusals below keep their one spelling.
    if not (value.isascii() and value.isprintable() and " " not in value):
        if _carries_whitespace_or_control(value):
            raise ConfigError(
                f"{name}: contains whitespace or a control character, which no request "
                "header, query value or cookie can carry"
            )
        if _carries_hidden_whitespace(value) or not value.isascii():
            raise ConfigError(
                f"{name}: contains a character no request header can carry "
                "(non-ASCII or invisible); use ASCII, so every carrier "
                "spells the same bytes"
            )
    if share_link and not _SHARE_LINK_BREAKERS.isdisjoint(value):
        raise ConfigError(
            f'{name}: contains one of ; , " \\ + & # %, which end the auth cookie or '
            "change a ?token= share link; use letters, digits and - . _ ~"
        )
    # ASCII by now, so the length is the byte count.  Variety is the other
    # half of the length floor: a 32-byte token of one repeated character
    # ("x" * 32) passes the byte count and is the first guess any dictionary
    # of placeholder secrets tries, throttle or not.  Rebrew's ops-token
    # rule refuses it for the same reason; here, in the one validator both
    # tokens share, the dashboard token gets the same refusal.  Eight
    # distinct characters is the ops rule's floor, not an entropy estimate:
    # a generated token clears it trivially, a keyboard-mashed placeholder
    # does not.
    # Length first for the share-link arm: a short token is refused for
    # being short (its own message, pinned by the length test), and only a
    # token that clears the byte floor reaches the variety question.
    if share_link and len(value) < MIN_TOKEN_BYTES:
        raise ConfigError(f"{name}: must hold at least {MIN_TOKEN_BYTES} bytes")
    if len(set(value)) < 8:
        raise ConfigError(
            f"{name}: must not be a repeated low-variety value; "
            "use a random token (e.g. openssl rand -hex 32)"
        )
    return value


def token() -> str | None:
    """Bearer token, or None when no token is configured.

    The value is never logged, never rendered and never interpolated into an
    error: :func:`validate_token` reports what is wrong with it by class, not
    by content.
    """
    return validate_token(_raw("RECOVERAGE_TOKEN"))


def cors() -> bool:
    """Whether cross-origin requests are processed at all."""
    return _bool_var("RECOVERAGE_CORS")


def cors_origins() -> list[str]:
    """Origins allowed to read the API, from a comma-separated list.

    Splits on commas and drops empty items so a trailing comma
    (``a,b,``) is the two origins it looks like, not a third empty one.

    An item carrying a control character is an error, not an entry: it can
    never equal a browser's Origin, so storing it would leave --cors on with
    an allowlist one item short of what the operator wrote.

    A variable that is set but yields no origin is an error for the same reason
    (:func:`snapshot_override` and :func:`_str_var` draw the line there): the unit
    file, the container env and the CI job all spell "not configured" as an
    empty value, and this is the one that would otherwise start a server with
    CORS on and an allowlist of nothing, so every cross-origin read is refused
    and the only clue is a browser console the operator may not open.  The empty
    value is only one spelling of it: separators and whitespace (``,``, ``" ,
    "``) leave the same empty list, so the check is on the parsed result.
    """
    raw = _raw("RECOVERAGE_CORS_ORIGIN")
    if raw is None:
        return []
    origins: list[str] = []
    for item in (strip_ascii_whitespace(part) for part in raw.split(",")):
        if not item:
            continue
        if _CONTROL_CHAR_RE.search(item):
            raise ConfigError(f"RECOVERAGE_CORS_ORIGIN: {item!r} contains a control character")
        origins.append(item)
    if not origins:
        raise ConfigError(
            "RECOVERAGE_CORS_ORIGIN: set but empty (unset it, or name at least one origin)"
        )
    return origins


def parse_log_level(raw: str) -> int:
    """Resolve a log level *raw* to its ``logging`` level number.

    Accepts a level name, case-insensitively (``WARNING``, ``Warn``, ``warn``),
    or a bare ASCII number, so a service can pass whatever ``logging`` calls a
    level.  Rejecting an unknown name matters: it would otherwise reach
    ``basicConfig`` and leave the logger at WARNING, quieter than the operator
    asked for, with nothing on stderr to say so.

    The numeric arm is held to the same floor as the name arm: a number
    outside the stdlib's own table (9999, 3, 25) is not a level ``logging``
    calls one, and it silences the process the same way an unknown name does,
    only further.  ``RECOVERAGE_LOG_LEVEL=9999`` used to start a server whose
    every record sits below the threshold, so the start banner, the request
    lines and the health transitions were all gone, and the banner rendered
    ``log_level=Level 9999`` as though the operator had asked for a level by
    name.
    """
    name = strip_ascii_whitespace(raw).upper()
    if name in LOG_LEVELS:
        return LOG_LEVELS[name]
    if name.isascii() and name.isdigit():
        # _as_int, not int(): a run of digits past CPython's conversion limit
        # fails the conversion, not the parse, and that is a bad value, not a
        # crash.  Its own ConfigError is dropped so the raise below is the one
        # message the caller reads.
        try:
            value = _as_int("log level", raw)
        except ConfigError:
            pass
        else:
            if value in _LOG_LEVEL_VALUES:
                return value
    raise ConfigError(
        f"{raw!r} is not a log level (use one of: {_LOG_LEVEL_NAMES}, or {_LOG_LEVEL_NUMBERS})"
    )


def log_level() -> int:
    """Threshold of the root logger, as a ``logging`` level number."""
    raw = _raw("RECOVERAGE_LOG_LEVEL")
    if raw is None:
        return DEFAULT_LOG_LEVEL
    try:
        return parse_log_level(raw)
    except ConfigError as exc:
        raise ConfigError(f"RECOVERAGE_LOG_LEVEL: {exc}") from None


#: The last ``RECOVERAGE_SNAPSHOTS`` spelling and the path it resolved to,
#: keyed like ``_paths._CACHED_OVERRIDE``: ``snapshot_override`` is read on
#: the request path (``server`` asks it on every stats/data render, for the
#: ``is not None`` portable check beside the payload), and ``Path`` +
#: ``expanduser`` answered the same string identically on every call (a
#: local micro-timing once put that at ~1-4 µs; no gate holds the figure
#: and it decides nothing -- the memo is for the identical-answer reuse).
#: One entry, replaced whole when the
#: raw value differs: a changed variable re-derives exactly once, and a
#: ``HOME`` retarget under the same spelling is not re-read per request --
#: the same freeze ``_paths.coverage_source`` already takes on its resolve.
#: A refused value is never filed, so the refusal still raises per call.
_SNAPSHOT_OVERRIDE_CACHE: tuple[str, Path, int] | None = None
#: Ticket the cached entry was minted at; see ``snapshot_override``.
_SNAPSHOT_OVERRIDE_TICKET = 0
#: Guards ``_SNAPSHOT_OVERRIDE_CACHE``: ``snapshot_override`` is read on
#: every request thread, so the publish check and the assignment must be
#: one critical section -- apart, a thread paused in ``expanduser`` (or
#: between the environ re-check and the publish) while a peer publishes a
#: fresher entry under the same raw spelling -- a ``HOME`` retarget --
#: must not overwrite it with its stale resolution (the lost update
#: ``_paths._CACHED_LOCK`` exists to prevent there); the re-check and the
#: publish are one critical section so the stale publisher files nothing.
#: Held only across the read/publish, never across ``expanduser``.
_SNAPSHOT_OVERRIDE_CACHE_LOCK = threading.Lock()


def reset_snapshot_override_cache() -> None:
    """Drop the memo under its lock, and reset the ticket beside it.

    A test that assigns the cache directly races a publisher that read the
    old tuple, minted a ticket, and files after the reset -- either the
    stale publish lands in the fresh cache, or the ticket ordering compares
    against a counter the reset forgot.  Clearing both in one critical
    section makes the reset atomic against ``snapshot_override``.
    """
    global _SNAPSHOT_OVERRIDE_CACHE, _SNAPSHOT_OVERRIDE_TICKET
    with _SNAPSHOT_OVERRIDE_CACHE_LOCK:
        _SNAPSHOT_OVERRIDE_CACHE = None
        _SNAPSHOT_OVERRIDE_TICKET = 0


def snapshot_override() -> Path | None:
    """Explicit portable snapshot directory; unset means live project metadata.

    A value padded with surrounding whitespace is refused, not trimmed: a
    unit file that carries it by accident names a directory with spaces in
    its name, which matches no documents and reads as a healthy empty
    dashboard, while trimming would silently accept a spelling no other
    path setting here accepts trimmed (a bind address or token carrying
    the same padding cannot be presented at all).  The banner is the only
    place the padded path would show, and only after the listener binds.
    """
    global _SNAPSHOT_OVERRIDE_CACHE, _SNAPSHOT_OVERRIDE_TICKET
    raw = _raw("RECOVERAGE_SNAPSHOTS")
    if raw is None:
        return None
    # ``path_setting_error`` is the blank/padded verdict the backup
    # directory and the backup ``--to`` flag share, invisible edges
    # included: see its docstring for why ``strip()`` alone missed them.
    if path_setting_error(raw) == "empty":
        raise ConfigError("RECOVERAGE_SNAPSHOTS: set but empty (unset it, or give it a path)")
    if path_setting_error(raw) == "padded":
        raise ConfigError(
            f"RECOVERAGE_SNAPSHOTS: {raw!r} carries leading or trailing whitespace; "
            "no directory is named that way (unset it, or give it a path)"
        )
    with _SNAPSHOT_OVERRIDE_CACHE_LOCK:
        cached = _SNAPSHOT_OVERRIDE_CACHE
        if cached is not None and cached[0] == raw:
            return cached[1]
        # Mint this miss's ticket under the same lock that reads the cache,
        # before resolving: two publishers paused in ``expanduser`` over
        # one empty cache are ordered by it (see the cache's comment), and
        # a hit arm needs none.
        _SNAPSHOT_OVERRIDE_TICKET += 1
        ticket = _SNAPSHOT_OVERRIDE_TICKET
    try:
        resolved = Path(raw).expanduser()
    except RuntimeError:
        # ``Path.expanduser`` raises RuntimeError when no home can be
        # determined (no HOME/USERPROFILE and no passwd entry).  A tilde
        # spelling there is a path the operator meant to expand, so it is
        # a misconfiguration, not a literal directory name.
        raise ConfigError(
            f"RECOVERAGE_SNAPSHOTS: {raw!r} expands a home directory this host cannot determine"
        ) from None
    # File only while the environ still spells the raw this entry resolved
    # from, and only over an entry that is not fresher than this call's read:
    # a peer flipping the variable between the read above and here leaves the
    # next caller a miss on its own key rather than a poisoned hit under the
    # old spelling, and a thread paused in ``expanduser`` (or a peer publishing
    # a fresher resolution under the SAME raw spelling -- a ``HOME`` retarget
    # -- while this thread was paused) must not clobber the fresh entry with
    # its stale one, or the next caller would be handed the stale path
    # indefinitely.  The check and the assignment are one critical section,
    # so no peer publishes in between them.  This call still answers its
    # own read.
    with _SNAPSHOT_OVERRIDE_CACHE_LOCK:
        current = _SNAPSHOT_OVERRIDE_CACHE
        if _raw("RECOVERAGE_SNAPSHOTS") == raw and (
            current is cached or current is None or current[0] != raw or current[2] < ticket
        ):
            _SNAPSHOT_OVERRIDE_CACHE = (raw, resolved, ticket)
    return resolved


def check_snapshot_override() -> None:
    """Reject an offline snapshot source that is not a readable directory."""
    override = snapshot_override()
    if override is None:
        return
    try:
        # One stat decides both arms ``exists``/``is_dir`` spent two on:
        # an absent path raises ``FileNotFoundError``, the allowed arm.  A
        # ``ConfigError`` for a present non-directory is not an ``OSError``,
        # so it passes through the arms below untouched, and every other
        # ``OSError`` (an unreadable ancestor, a loop) reaches the same
        # unreadable refusal the two-stat spelling's ``exists`` raised.
        if not _S_ISDIR(override.stat().st_mode):
            raise ConfigError(f"RECOVERAGE_SNAPSHOTS: {override} is not a directory")
    except FileNotFoundError:
        return
    except OSError as exc:
        raise ConfigError(
            f"RECOVERAGE_SNAPSHOTS: {override} is not readable ({exc.strerror})"
        ) from None


def check_unknown_vars() -> None:
    """Fail on any ``RECOVERAGE_*`` variable this module does not read.

    A misspelled name would otherwise be a silent no-op: the server starts
    with its defaults and the operator believes the environment was applied.
    """
    unknown = sorted(
        name for name in os.environ if name.startswith(ENV_PREFIX) and name not in KNOWN_VARS
    )
    if unknown:
        raise ConfigError(
            f"unknown configuration variable(s): {', '.join(unknown)} "
            f"(known: {_KNOWN_VARS_SPELLING})"
        )


def active_config(
    *,
    port: int,
    bind: str,
    allow_remote: bool,
    cors: bool,
    cors_origin: Sequence[str],
    token: str | None,
    snapshots: PurePath | None,
    log_level: int,
    max_connections: int,
    client_timeout: int,
) -> dict[str, str]:
    """Render the settings `serve` runs with.

    The one rendering, read by the startup banner, by `recoverage config` and
    by ``/api/health``'s config block, so a second place formatting a setting
    is a second answer to "what is it running with".

    Takes the ALREADY RESOLVED values rather than re-reading the environment,
    so the banner reports what the flags overrode and cannot drift from the
    behavior.  The token is rendered as ``set``/``unset``: its presence changes
    what the server does, its value is a secret.
    """
    return {
        "bind": bind,
        "port": str(port),
        "allow_remote": str(allow_remote).lower(),
        "cors": str(cors).lower(),
        "cors_origin": ",".join(cors_origin) or "none",
        "source": str(snapshots) if snapshots is not None else "live project",
        "log_level": logging.getLevelName(log_level),
        "token": "set" if token else "unset",
        "max_connections": str(max_connections),
        "client_timeout": str(client_timeout),
    }
