"""Typer CLI for recoverage — coverage dashboard for binary-matching projects."""

from __future__ import annotations

import contextlib
import contextvars
import hashlib
import io
import json
import logging
import math
import os
import platform
import signal
import socket
import stat
import subprocess
import sys
import threading
import unicodedata
import webbrowser
from collections.abc import Callable, Generator, Mapping
from decimal import Decimal
from pathlib import Path
from typing import IO, Any, NamedTuple, NoReturn
from urllib.parse import urlsplit

import typer
from rebrew.coverage.toml import CoverageSnapshot, CoverageTomlError
lazy from rebrew.utils import floor_pct
lazy from rich.theme import Theme

from recoverage import clock, config, metrics
from recoverage import logging_setup as _logging_setup
from recoverage._paths import coverage_source
from recoverage.backup import BACKUP_OVERDUE_HOURS as _BACKUP_OVERDUE_HOURS
from recoverage.config import parse_ascii_int
from recoverage.documents import COVERAGE_GLOB, cache_dir, snapshot_set
from recoverage.reporting import (
    CSV_HEADER,
    ExportFormat,
    Verdict,
    VerdictStatus,
    csv_row,
    gate,
    markdown_text,
    section_row,
)
from recoverage.status_colors import RICH_STYLES

# ``check-backup``'s bound (``_BACKUP_OVERDUE_HOURS`` above), read off its owner
# at import so the flag's default and its help cannot drift from
# ``backup.BACKUP_OVERDUE_HOURS`` -- the value ``check_backup_freshness`` itself
# defaults to. The option is evaluated at decoration time, before the lazy
# ``recoverage.backup`` imports the command bodies use.

# The log shape lives in the leaf (see logging_setup); these
# assignments keep the names reachable -- and defined -- here, where
# `serve`, the ops callback and the tests have always read them.
__all__ = [
    "LOG_DATEFMT",
    "LOG_FORMAT",
    "ClockStampedFilter",
    "ExportFormat",
    "StructuredFormatter",
    "app",
    "backup",
    "check",
    "check_backup",
    "config_cmd",
    "coverage_source_or_exit",
    "dashboard_url",
    "export",
    "main",
    "open_browser",
    "open_cmd",
    "regen",
    "restore",
    "restore_drill",
    "schema_cmd",
    "serve",
    "stats",
    "verify",
    "verify_backups",
]

LOG_FORMAT = _logging_setup.LOG_FORMAT
LOG_DATEFMT = _logging_setup.LOG_DATEFMT
ClockStampedFilter = _logging_setup.ClockStampedFilter
StructuredFormatter = _logging_setup.StructuredFormatter
_StderrHandler = _logging_setup._StderrHandler

#: The root help's examples, as (command, what it does), printed as one block
#: with the comments in a column: typer hands the epilog to Rich as written, so
#: a single newline stays a line break and the padding survives. Every line
#: fits the 80 columns a terminal opens at, and the widest stays 78 wide or less:
#: a 79-column line wrapped on the Windows runner (CI run 42755913889).
_HELP_EXAMPLES: tuple[tuple[str, str], ...] = (
    ("recoverage", f"start the dashboard on :{config.DEFAULT_PORT}"),
    ("recoverage serve --port 3000", "the same, on another port"),
    ("recoverage stats", "coverage per section (table)"),
    ("recoverage export --format csv > cov.csv", "the same rows as CSV"),
    ("recoverage check --min-coverage 50", "CI gate: exit 1 below 50%"),
    ("recoverage regen", "refresh the live view"),
    ("recoverage open", "open the running dashboard"),
    ("recoverage config", "what serve would start with"),
    ("recoverage schema", "clispec 0.3 document, no project and no network"),
)
_HELP_EXAMPLE_WIDTH = max(len(command) for command, _ in _HELP_EXAMPLES)

app = typer.Typer(
    help="Coverage dashboard for binary-matching decompilation projects.",
    add_completion=True,
    rich_markup_mode="rich",
    # -h alongside --help, on the group and on every subcommand: the man page
    # documents it and POSIX readers reach for it first.  No command claims -h,
    # so the alias cannot shadow a flag, and one context setting covers the
    # whole tree rather than repeating the option per command.
    context_settings={"help_option_names": ["-h", "--help"]},
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        + "\n".join(
            f"  {command.ljust(_HELP_EXAMPLE_WIDTH)}  [dim]# {comment}[/dim]"
            for command, comment in _HELP_EXAMPLES
        )
        + "\n\n[bold]Prerequisites:[/bold]\n\n"
        "  Run inside a Rebrew project to read canonical metadata directly.\n\n"
        f"[dim]RECOVERAGE_SNAPSHOTS selects portable offline exports. "
        f"Serves the dashboard at "
        f"http://localhost:{config.DEFAULT_PORT}.[/dim]"
    ),
)

_log = logging.getLogger("recoverage")


def _counted(count: int, one: str, other: str) -> str:
    """*count* with the noun it takes: "1 document", "2 documents".

    The CLI is English-only, so the two-form ``one``/``other`` split is
    enough here; a translated surface needs CLDR categories (Polish, Russian,
    Arabic have more than two), which the SPA gets from ``Intl.PluralRules``
    rather than a second hand-written copy of the rules.
    """
    return f"{count:,} {one if count == 1 else other}"


# Color is emitted through _secho, never bare typer.secho, so the opt-outs are
# honored on a terminal too.  Click only strips ANSI when the stream is not a
# TTY, so a piped run already loses color, but NO_COLOR (https://no-color.org)
# and a dumb terminal are terminal conditions, and a user who sets either
# expects no escape codes.  The opt-outs only ever force color OFF: passing
# color=True would make click keep the codes even when stdout is a pipe.  Rich
# has its own detection for the two environment conditions and none for the
# flag, so the `stats` table is handed the resolved opt-out separately.
_color_disabled: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "recoverage_color_disabled", default=False
)


def _color_off() -> bool:
    if _color_disabled.get():
        return True
    # The no-color.org spec says NO_COLOR is honored whenever the variable
    # is present, even empty: a unit file spelling ``NO_COLOR=`` to switch
    # color off must not emit escapes into a log file where they are read
    # as garbage.  ``"NO_COLOR" in os.environ`` is that presence test;
    # truthiness of the value is not.
    if "NO_COLOR" in os.environ:
        return True
    return os.environ.get("TERM") == "dumb"


def _secho(message: str, **styles: Any) -> None:
    # ESC and C1 bytes in document text drive the operator's terminal
    # (clear screen, OSC title/clipboard); tab and LF keep their
    # structural use (the multi-line refusal above).  CR has no structural
    # use in a message this program builds -- LF separates its lines -- and
    # in a value riding the message it returns the cursor to column zero
    # and overwrites what was printed, so it takes the sanitizer like
    # every other control.  The sanitizer is a no-op on clean text, so
    # styled literals are untouched.
    message = "".join(ch if ch in "\t\n" else metrics.terminal_safe(ch) for ch in message)
    foreground = styles.get("fg")
    if isinstance(foreground, str) and foreground in RICH_STYLES:
        styles["fg"] = tuple(bytes.fromhex(RICH_STYLES[foreground].removeprefix("#")))
    typer.secho(message, color=False if _color_off() else None, **styles)


def _no_color_callback(value: bool) -> bool:
    """Turn the opt-out on at parse time, wherever the flag was spelled.

    Every command declares the option, so ``recoverage --no-color stats`` and
    ``recoverage stats --no-color`` are the same run.  A parse-time callback is
    what makes that true: the command body has not run yet, and the first
    colored line of ``stats`` is printed from inside it.
    """
    if value:
        _color_disabled.set(True)
    return value


def _no_color_option() -> Any:
    """The ``--no-color`` option, one spelling for the group and each command."""
    return typer.Option(
        False,
        "--no-color",
        help="Disable colored output (overrides NO_COLOR and TERM=dumb).",
        callback=_no_color_callback,
    )


def _argv_requests_no_color() -> bool:
    """Whether raw argv names ``--no-color`` before any callback runs.

    Click validates every option before it runs a callback, and Typer's
    Rich help/usage renderer builds its console when the module loads,
    so a parse-time callback (``_no_color_callback``) is too late for
    either: ``recoverage --no-color --bogus`` answered with the colored
    usage block and ``recoverage --no-color --help`` with the colored
    help, while the command body's own lines honored the flag.
    Reading the intent from argv at import time — the same pre-parse
    scan ``_argv_requests_json`` runs for the error envelope — and
    setting Typer's own disable-terminal switch before the renderer
    reads it is what reaches those two surfaces.  ``NO_COLOR`` and
    ``TERM=dumb`` need no scan: Rich already honors both.
    """
    return "--no-color" in sys.argv[1:]


if _argv_requests_no_color():
    # Typer reads _TYPER_FORCE_DISABLE_TERMINAL once, when its Rich
    # console helper loads, and forces that console non-terminal (no
    # colour) from it.  Set it only for a run that asked, and only when
    # the operator has not set it herself: her value names her terminal,
    # and the flag is this run's opt-out, not a rewrite of her env.
    os.environ.setdefault("_TYPER_FORCE_DISABLE_TERMINAL", "1")


_OUTPUT_CHOICES = frozenset({"auto", "text", "json"})
_output_choice: contextvars.ContextVar[str] = contextvars.ContextVar(
    "recoverage_output", default="auto"
)


def _accept_output_format(value: str) -> str:
    """Reject anything but auto, text, or json before a command runs."""
    if value not in _OUTPUT_CHOICES:
        raise typer.BadParameter("must be one of auto, text, json")
    _output_choice.set(value)
    return value


def _accept_json_flag(value: bool) -> bool:
    """Root ``--json`` requests JSON unless ``-o text`` already won."""
    if value and _output_choice.get() != "text":
        _output_choice.set("json")
    return value


#: The argv of the invocation currently being parsed, when a caller drives
#: the app in-process (``CliRunner.invoke(app, args)`` passes ``args``
#: explicitly and never replaces ``sys.argv``). The pre-callback scanner
#: reads intent from these tokens first; a real console run leaves the
#: slot empty and ``sys.argv`` is the source. Cleared when the parse ends,
#: so a stale slot never answers for a later process-level run.
_invoked_argv: contextvars.ContextVar[tuple[str, ...] | None] = contextvars.ContextVar(
    "recoverage_invoked_argv", default=None
)


def _effective_argv() -> list[str]:
    """The tokens the current parse is reading, prog name aside."""
    invoked = _invoked_argv.get()
    if invoked is not None:
        return list(invoked)
    return sys.argv[1:]


def _json_on(flag: bool) -> bool:
    """Whether this run writes JSON. ``-o text`` wins over ``--json``.

    ``auto`` stays text, including when stdout is not a terminal: the pipe
    contract is text unless the caller asks.
    """
    choice = _output_choice.get()
    if choice == "json":
        return True
    if choice == "text":
        return False
    return flag


def _argv_requests_json() -> bool:
    """Whether raw argv names JSON output before the callback runs.

    Root-level parse errors (unknown option, bad value) are raised before
    ``_app_callback`` sets ``_output_choice``, so ``_json_on`` is still
    "auto". This reads the intent from ``sys.argv`` with ``-o text`` winning,
    mirroring ``_json_on``.

    Repeated ``-o``/``--output`` follow click's last-value-wins: only the
    final spelling decides, so ``-o bogus -o json`` reads as json intent
    and ``-o json -o bogus`` as text. The pre-callback scanner must agree
    with the validated value click ends on, or an envelope would answer a
    value click never accepted (and a rejected value would come back as
    prose beside an explicit ``--json``).
    """
    argv = _effective_argv()
    # Click collects every -o before validating the last, and the root
    # --json callback yields to any accepted choice: so the scanner first
    # finds the last -o value and whether --json appears at all, then
    # folds them the way _json_on does (an accepted choice outranks the
    # flag; a rejected value leaves the flag as the intent).
    choice: str | None = None
    json_flag = False
    i = 0
    while i < len(argv):
        tok = argv[i]
        if tok in ("--", "-h", "--help"):
            break
        if tok in {"-o", "--output"}:
            if i + 1 < len(argv):
                choice = argv[i + 1]
                i += 2
                continue
        elif tok.startswith("--output="):
            choice = tok.split("=", 1)[1]
        elif tok.startswith("-o") and len(tok) > 2 and not tok.startswith("--"):
            # Click reads `-o=json` as the value `=json` (hence a usage
            # error), never as `json`; the scanner choice only decides text
            # vs the envelope, so strip the `=` to read the intent the
            # operator spelled.  The rejected spelling still exits 2; the
            # envelope is the last stderr line either way.
            choice = tok[2:].removeprefix("=")
        elif tok == "--json":
            json_flag = True
        elif tok.startswith("-") and not tok.startswith("--") and tok != "-":
            j = tok.find("o")
            if j >= 0:
                val = tok[j + 1 :].removeprefix("=")
                if val:
                    choice = val
                elif i + 1 < len(argv):
                    choice = argv[i + 1]
                    i += 1
        i += 1
    if choice in {"text", "json", "auto"}:
        return choice == "json"
    return json_flag


def _argv_names_output() -> bool:
    """Whether raw argv spells an output choice or the --json flag.

    The error hooks consult the stored choice only where argv named
    neither: a bare ``--bogus`` carries no intent, so a choice an eager
    callback stored for this invocation still decides, while a stale
    choice from an earlier in-process run never overrides an argv that
    named text.
    """
    argv = _effective_argv()
    i = 0
    while i < len(argv):
        tok = argv[i]
        if tok in ("--", "-h", "--help"):
            break
        if tok in {"-o", "--output"}:
            return True
        if tok.startswith("--output=") or tok == "--json":
            return True
        if tok.startswith("-o") and len(tok) > 2 and not tok.startswith("--"):
            return True
        if tok.startswith("-") and not tok.startswith("--") and tok != "-" and "o" in tok:
            return True
        i += 1
    return False


def _usage_context_for_argv() -> Any:
    """The click context for the command argv names, or ``None``.

    ``BadOptionUsage`` reaches the rich error hook without ``ctx`` (the
    parser never attaches one), so its panel prints with no usage line.
    This builds the context the usage line needs from the command path in
    ``sys.argv`` alone: bare tokens descend the command tree, option
    values (``-o``'s, say) are skipped, and an unknown token answers
    ``None`` so the panel stays exactly as upstream printed it.
    """
    from typer._click.core import Context
    from typer.main import get_command

    argv = _effective_argv()
    tokens: list[str] = []
    i = 0
    while i < len(argv):
        tok = argv[i]
        if tok in ("--", "-h", "--help"):
            break
        if tok in {"-o", "--output"}:
            i += 2
            continue
        if not tok.startswith("-") and tok != "-":
            tokens.append(tok)
        i += 1
    root = get_command(app)
    ctx = Context(root, info_name=root.name or "recoverage")
    # Resolve each token against the current group's commands; the first
    # unknown token stops the descent (the error is not this command's).
    for tok in tokens:
        commands = getattr(ctx.command, "commands", None)
        if not commands or tok not in commands:
            return None
        ctx = Context(commands[tok], info_name=tok, parent=ctx)
    return ctx


def _write_error(kind: str, message: str, hint: str) -> None:
    """Write one clispec error object as the next stderr line."""
    payload = {"error": {"kind": kind, "message": message, "hint": hint}}
    sys.stderr.write(json.dumps(payload, separators=(",", ":")) + "\n")
    sys.stderr.flush()


def _archive_json(info: Any, *, left_out: bool = False) -> str:
    """The JSON rendering of a verified backup archive.

    *left_out* adds the project paths a just-written backup did not carry.
    """
    payload: dict[str, Any] = {
        "path": str(info.path),
        "created": info.created,
        "bytes": info.total_bytes,
        "members": [
            {"name": name, "size": size, "sha256": digest} for name, size, digest in info.members
        ],
    }
    if left_out:
        payload["left_out"] = [
            {"document": document, "key": key, "path": path}
            for document, key, path in info.left_out
        ]
    return _dumps(payload)


def _dumps(payload: Any) -> str:
    """One JSON document. A list becomes the items envelope. Compact off a TTY.

    A payload carrying an exact ``Decimal`` (the ``check`` gate document's
    deciding threshold) spells it through ``recoverage.ops.encode_wire_value`` with
    its own digits rather than ``float``: ``float`` collapsed
    ``57.500000000000000001`` to ``57.5`` in the echo, so a reader
    recomputing the verdict from the echoed threshold reached the
    opposite verdict from the one decided. The fallback runs only when
    the C encoder refuses the ``Decimal``; every other payload keeps
    ``json.dumps`` byte for byte, and a ``Decimal``-sourced document is
    still one JSON number a reader parses the same way.
    """
    if isinstance(payload, list):
        payload = {"items": payload, "total": len(payload)}
    try:
        # A closed stdout (`>&-`) leaves sys.stdout as None; that is a pipe
        # nobody reads, so the compact spelling is the honest one and the
        # write that follows reports the truncation through main().
        if sys.stdout is not None and sys.stdout.isatty():
            return json.dumps(payload, indent=2)
        return json.dumps(payload, separators=(",", ":"))
    except TypeError:
        from recoverage.ops import encode_wire_value

        return encode_wire_value(payload)


#: The click ``show`` methods as they stood before any hook in this
#: process wrapped them, keyed by exception class. A sibling package
#: sharing typer's vendored click classes (``rebrew.cli`` shares them,
#: and ``recoverage.ops`` loads ``rebrew.ops``, which loads ``rebrew.cli``)
#: installs its own ``show`` on top of this one, reading JSON intent its
#: own way (first ``-o`` wins in its argv scan). Re-asserting this hook
#: after such an import must wrap these pre-hook originals, not the
#: foreign hook: the foreign layer would otherwise still envelope a
#: rejection this argv spelled as text (`-o json -o bogus`), and a stale
#: ``json`` choice from an earlier in-process invocation would envelope
#: through the foreign layer even where this hook had already refused.
#: The pre-hook ``show``/``__init__`` originals are stored as attributes
#: on the exception classes themselves (``_recoverage_show_original``,
#: ``_recoverage_init_original``), populated once at first install: at
#: most one entry per class, and no module-level container to bound.
#: Same pre-hook capture for typer's ``rich_format_error`` and for the
#: exception ``__init__``: the sibling package re-wraps the rich
#: formatter lazily, when the first click exception is constructed, so
#: re-asserting at import time alone loses the next error to it. The
#: ``__init__`` wrap below re-asserts both hooks at every construction
#: -- after the sibling's own wrap has run (its ``__init__`` calls into
#: ours) and before typer looks the formatter up at format time. The
#: stored originals keep the re-assert a wrap of the true click/typer
#: functions, never of the sibling's hook, so exactly one JSON decision
#: -- this argv's last ``-o``, as both formatters here read it -- sits
#: on top whichever library was imported last.
_RICH_FORMAT_ERROR_ORIGINAL: Any = None


def _true_original(candidate: Any) -> Any:
    """Unwrap foreign hook layers to the function this hook may wrap.

    This package and rebrew's CLI both hook the shared typer click
    classes by wrapping the current callable and stashing the wrapped
    one as an ``_orig`` default argument. When the sibling was imported
    first, the first capture here would stash its hook as the
    "original" and every re-assert would wrap it again, leaving its
    JSON decision under ours. Following ``__defaults__`` to the callable
    a foreign hook captured reaches the true click/typer function,
    which is the only wrap the re-assert may sit on. A hook of ours
    stops the walk: its stash is already a pre-hook original.
    """
    seen: set[int] = set()
    current = candidate
    while id(current) not in seen:
        seen.add(id(current))
        if getattr(current, "_recoverage_hook", False):
            break
        defaults = getattr(current, "__defaults__", None) or ()
        nested = defaults[-1] if defaults and callable(defaults[-1]) else None
        if nested is None or nested is current:
            break
        if getattr(nested, "__module__", None) == __name__:
            break
        current = nested
    return current


def _install_click_error_hook() -> None:
    """JSON mode turns Click errors into the stderr envelope. Text mode stays human.

    The classes are typer's vendored ``_click`` copies, not the public
    ``click`` ones: they are distinct classes (`issubclass` is False both
    ways), so patching public ``click`` would patch classes typer never
    raises. ``_click`` is a private namespace, so a typer release that
    moves it must fail here loudly rather than install a hook that never
    fires; the floor in pyproject.toml holds the release that provides it.

    Safe to re-run: a foreign hook installed over ours (see
    stored pre-hook originals) is replaced by a fresh wrap of the true
    click originals, so the JSON decision -- this argv's last ``-o``,
    as ``rich_format_error`` below already reads it -- stays the one on
    top whichever library was imported last.
    """
    from typer import rich_utils
    from typer._click.exceptions import ClickException
    from typer._click.exceptions import UsageError as ClickUsageError

    for cls in (ClickException, ClickUsageError):
        original = cls.__dict__.get("_recoverage_show_original") or _true_original(cls.show)
        setattr(cls, "_recoverage_show_original", original)  # noqa: B010 - see pre-hook capture note above
        if not getattr(cls.show, "_recoverage_hook", False):

            def show(self: ClickException, file: Any = None, _orig: Any = original) -> None:
                # Same decision as rich_format_error below: the argv scanner
                # outranks a stored choice, which an earlier in-process
                # invocation may have left at ``json``.
                if _argv_requests_json() or (
                    _output_choice.get() == "json" and not _argv_names_output()
                ):
                    kind = "usage" if isinstance(self, ClickUsageError) else "failure"
                    _write_error(kind, self.format_message(), "")
                    return
                _orig(self, file=file)

            setattr(show, "_recoverage_hook", True)  # noqa: B010 - dynamic attribute ty cannot declare on a plain function
            setattr(cls, "show", show)  # noqa: B010 - replacing click's method ty rejects as an assignment
        # Re-assert at every construction: the sibling package wraps the
        # rich formatter from its own __init__ hook, which runs before
        # this one (its wrapper calls into ours), so by the time the
        # true __init__ returns the formatter must already be ours again
        # for typer's format-time lookup. Only classes defining their
        # own __init__ get a wrap; an inherited one is reached through
        # the base class's wrap.
        if "__init__" in cls.__dict__:
            init_original = (
                cls.__dict__.get("_recoverage_init_original") or cls.__dict__["__init__"]
            )
            setattr(cls, "_recoverage_init_original", init_original)  # noqa: B010 - see pre-hook capture note above
            if not getattr(cls.__dict__["__init__"], "_recoverage_hook", False):

                def init_hook(
                    self: Any, *args: Any, _orig: Any = init_original, **kwargs: Any
                ) -> None:
                    _orig(self, *args, **kwargs)
                    _install_click_error_hook()

                setattr(init_hook, "_recoverage_hook", True)  # noqa: B010 - dynamic attribute ty cannot declare on a plain function
                setattr(cls, "__init__", init_hook)  # noqa: B010 - replacing click's method ty rejects as an assignment

    # Typer routes ClickException through rich_utils.rich_format_error when
    # rich is present, bypassing .show(). Hook that path too so JSON mode
    # emits the stderr envelope for parse errors.
    global _RICH_FORMAT_ERROR_ORIGINAL
    if _RICH_FORMAT_ERROR_ORIGINAL is None:
        _RICH_FORMAT_ERROR_ORIGINAL = _true_original(rich_utils.rich_format_error)
    original_rich = _RICH_FORMAT_ERROR_ORIGINAL
    if not getattr(rich_utils.rich_format_error, "_recoverage_hook", False):

        def rich_format_error(self: ClickException) -> None:
            # Root-level parse errors arrive before the callback sets
            # _output_choice; the raw argv is the only source of intent.
            # The choice is consulted only when the argv scanner has no
            # intent of its own: a stale choice from an earlier in-process
            # invocation (CliRunner reuses one process) must not envelope
            # a rejection this argv spelled as text, and a fresh -o json
            # must envelope even where no choice was ever stored.
            argv_json = _argv_requests_json()
            if argv_json or (_output_choice.get() == "json" and not _argv_names_output()):
                kind = "usage" if isinstance(self, ClickUsageError) else "failure"
                _write_error(kind, self.format_message(), "")
                return
            # Typer's parser raises BadOptionUsage ("Option '--x' requires
            # an argument.") with no ctx, so rich_format_error prints the
            # panel alone: no usage line, no `Try ... -h` hint, unlike
            # every sibling usage error. Attach the command the argv
            # names so the panel gets the same two lines.
            if isinstance(self, ClickUsageError) and getattr(self, "ctx", None) is None:
                ctx = _usage_context_for_argv()
                if ctx is not None:
                    self.ctx = ctx
            original_rich(self)

        rich_format_error._recoverage_hook = True  # ty: ignore[missing-attribute]
        rich_utils.rich_format_error = rich_format_error  # ty: ignore[invalid-assignment]

    # Typer's _main reads args from its parameter when a caller passes them
    # (CliRunner does) and from sys.argv otherwise. The root click command
    # does not exist yet when this hook installs (no commands registered),
    # so the wrapper cannot patch its main here; main() below captures the
    # args it was handed into _invoked_argv before delegating, which is
    # the same moment the scanner needs them.


_install_click_error_hook()


def _version_callback(value: bool) -> None:
    if value:
        from recoverage import __version__

        # __version__ is the single source of truth (pyproject.toml reads it to
        # write the wheel's METADATA, the man page's .TH header repeats it and
        # `/api/health` and Potato Mode serve it), so this flag reads it too
        # rather than asking the installed distribution's metadata, which is
        # only a second copy of it.  Asking the metadata let this one surface
        # answer differently from the rest of the same process: an editable
        # install whose .dist-info was written by the last sync, a vendored
        # checkout and a zipapp built from the sources all carry the version of
        # whenever they were installed, so a `--version` beside an
        # `/api/health` naming the same build reported two releases at once.  A
        # stale `.dist-info` also used to answer with a rich traceback and exit
        # 1, and this is the one question a script asks before anything else;
        # the module's own constant answers it in every one of those trees.
        typer.echo(f"recoverage {__version__}")
        raise typer.Exit


#: Options that take a value, long and short, across this CLI and the ops
#: group.  The missing-argument scan below reads the same inventory the
#: ``--help`` tables are built from; a new value option joins this set in
#: the same change, or the scan cannot see its swallowed flag.
_VALUE_OPTIONS = frozenset(
    {
        "--output",
        "--port",
        "--bind",
        "--cors-origin",
        "--token",
        "--log-level",
        "--target",
        "--format",
        "--min-coverage",
        "--section",
        "--to",
        "--max-age-hours",
        "--into",
        "--workspace",
        "--filestore",
        "--host",
        "--concurrency",
        "--allowed-hosts",
        "--otlp-endpoint",
    }
)
_VALUE_SHORTS = frozenset("otmsp")
#: Short flags that take no value; a cluster holding one never ends an
#: option's value, and a value short stops the walk either way.
_FLAG_SHORTS = frozenset("hVf")


def _is_flag_token(tok: str) -> bool:
    """Whether *tok* reads as a flag rather than an option's value.

    A long token (``--json``, ``--bogus``, a mistyped flag alike) or a
    letter short (``-o``, ``-h``, ``-x``) is flag intent; a negative
    number (``-5``), a lone ``-`` and any other token stay values, so
    ``--min-coverage -5`` still reaches its range validator.
    """
    if tok == "--":
        return True
    if tok.startswith("--"):
        return len(tok) > 2
    return tok.startswith("-") and len(tok) > 1 and tok[1].isalpha()


def _missing_option_value() -> str | None:
    """The value option argv leaves without its argument, as spelled.

    Click hands the next token to a value option even when that token is
    the following flag (``stats --target --json`` binds the target
    ``--json``), so the missing-argument error that a trailing
    ``--target`` gets never fires mid-argv and the next stage answers a
    stranger's error (no project, unknown target) for a flag the caller
    meant as a flag.  Scanning the effective argv for a value option
    directly followed by a flag token names it here instead.  Attached
    values (``--target=GAME``, ``-tGAME``) and values after ``--``
    are untouched.
    """
    argv = _effective_argv()
    i = 0
    while i < len(argv):
        tok = argv[i]
        if tok == "--":
            return None
        spelled: str | None = None
        if tok in _VALUE_OPTIONS:
            spelled = tok
        elif tok.startswith("--"):
            spelled = None
        elif tok.startswith("-") and len(tok) > 1 and tok != "-":
            body = tok[1:]
            pos = 0
            while pos < len(body):
                ch = body[pos]
                if ch in _FLAG_SHORTS:
                    pos += 1
                    continue
                if ch in _VALUE_SHORTS:
                    if pos == len(body) - 1:
                        spelled = "-" + ch
                    break
                break
        if spelled is not None:
            if i + 1 >= len(argv) or _is_flag_token(argv[i + 1]):
                return spelled
            i += 2
            continue
        i += 1
    return None


def _reject_missing_option_value() -> None:
    """Raise click's missing-argument usage error for a swallowed flag.

    Raised from the group callback, which runs after parsing but before
    any subcommand body, so the error renders through the same hooks as
    the parser's own (usage panel in text, ``usage`` envelope in JSON)
    and no body has read the swallowed value yet.
    """
    spelled = _missing_option_value()
    if spelled is None:
        return
    from typer._click.exceptions import BadOptionUsage

    raise BadOptionUsage(
        spelled,
        f"Option '{spelled}' requires an argument.",
        ctx=_usage_context_for_argv(),
    )


@app.callback()
def _app_callback(
    no_color: bool = _no_color_option(),
    output_format: str = typer.Option(
        "auto",
        "--output",
        "-o",
        help="Output mode before the subcommand: auto, text, or json. auto stays text.",
        callback=_accept_output_format,
        is_eager=True,
    ),
    json_output: bool = typer.Option(
        False,
        "--json",
        help="Output results as JSON. Same as -o json; -o text wins.",
        callback=_accept_json_flag,
        is_eager=True,
    ),
    version: bool = typer.Option(
        False,
        "--version",
        "-V",
        help="Show version and exit.",
        callback=_version_callback,
        is_eager=True,
    ),
) -> None:
    # The group runs before its subcommand, so this is the per-invocation
    # reset: the flag's own callback (and the subcommand's copy of it, parsed
    # later) turns the opt-out back on, and the next run starts clean.
    _color_disabled.set(no_color)
    # Eager callbacks stored a choice already. Apply again so -o text beats
    # --json whichever order click ran those callbacks in.
    if output_format == "text":
        _output_choice.set("text")
    elif output_format == "json" or json_output:
        _output_choice.set("json")
    else:
        _output_choice.set("auto")
    # The ops worker reads this same choice for its startup refusals:
    # ``ops`` renders them through ``ops._refuse`` rather than this
    # module's ``_fail`` (the mount is the one edge between them, and it
    # runs after every name here is bound), so the choice crosses
    # through the contextvar ``ops`` owns. Set on every invocation -- the
    # reset above runs through this callback, so a stale True from an
    # earlier in-process ``-o json`` run cannot envelope a text run.
    from recoverage.ops import _ops_json_output

    _ops_json_output.set(_output_choice.get() == "json")
    # After this invocation's own output choice is stored: the usage
    # hook envelopes from that choice, and a stale ``json`` from an
    # earlier in-process run must not envelope this run's refusal.
    _reject_missing_option_value()


# ── Helpers ────────────────────────────────────────────────────────


#: ``ExportFormat`` is re-exported under this module's name, defined in
#: ``reporting`` (the one definition, beside the renderers and media
#: types that switch on it), so the CLI option here and the ops gate
#: cannot accept different format sets.  The assignment keeps this
#: module's public surface (``tests/public_surface.txt`` names
#: ``recoverage.cli.ExportFormat``) while ``reporting`` owns the class.
ExportFormat = ExportFormat  # noqa: PLW0127  # re-export (see note above)


# Verdict colors for `check` output — one emit site colors every verdict.
_VERDICT_COLORS: dict[VerdictStatus, str] = {
    VerdictStatus.PASS: typer.colors.GREEN,
    VerdictStatus.SKIP: typer.colors.YELLOW,
    VerdictStatus.FAIL: typer.colors.RED,
}

# ONE spelling of the operator-facing rebuild advice so it cannot drift
# between the commands that embed it in their coverage-error messages.
_REBUILD_HINT = "(inspect project inputs or RECOVERAGE_SNAPSHOTS)"

#: The spellings a path argument ends with to name a directory.
_PATH_SEPARATORS = tuple(sep for sep in (os.sep, os.altsep, "/") if sep)


def _expanduser_path(raw: str, *, as_json: bool) -> Path:
    """``Path(raw).expanduser()`` that turns an undeterminable home into an exit.

    ``Path.expanduser`` raises RuntimeError when no home can be determined
    (no HOME/USERPROFILE and no passwd entry) and only for a tilde spelling,
    so the failure is a misconfigured path argument, not an empty one.
    """
    try:
        return Path(raw).expanduser()
    except RuntimeError:
        _fail(
            f"Error: {raw!r} expands a home directory this host cannot determine",
            f"{raw!r} expands a home directory this host cannot determine",
            2,
            as_json,
        )


def _pin_utf8(stream: IO[str], errors: str) -> None:
    """Reconfigure *stream* to encode UTF-8, whatever the locale's codec is.

    ``newline=""`` alongside the codec: a Windows text stdout translates a
    written ``"\\n"`` to ``"\\r\\n"``, so a JSON document or a Markdown table
    the ``export`` command spells with bare line feeds would gain a CR per
    line on redirect (and a section name already holding one would gain a
    second, reading back as a different name).  The CSV arm already
    reconfigured its stream this way on its own; pinning it here makes
    every stdout arm (`export` JSON/Markdown, `stats`, `check`) emit the
    bytes the document spells on every platform.
    """
    encoding = (getattr(stream, "encoding", None) or "").lower().replace("-", "")
    if encoding == "utf8" and errors == "strict":
        return
    # A stream that cannot be reconfigured (an in-memory test double, a pipe
    # wrapper) keeps its own codec; nothing here is worth failing.
    reconfigure = getattr(stream, "reconfigure", None)
    if reconfigure is None:
        return
    with contextlib.suppress(ValueError, OSError):
        reconfigure(encoding="utf-8", errors=errors, newline="")


def _use_utf8_stdout() -> None:
    """Make stdout encode UTF-8, whatever the environment's locale says.

    `export`, `check`, `stats`, `serve`, `config` and `regen` write target ids,
    section names and filesystem paths straight from the coverage documents
    and the project, and those come out of PE images and off a disk: any byte is
    possible.  stdout carries the locale's codec, so under LC_ALL=C (with
    locale coercion off) or a Windows code page the write raises
    UnicodeEncodeError part-way through the output, and for `serve` that is
    before the listener binds, so a checkout under a non-ASCII path is a
    traceback and an exit rather than a dashboard.

    ``replace``, not ``strict``: with the codec pinned to UTF-8 the only text
    this stream still cannot encode is a lone surrogate, which reaches Python
    from ``os.fsdecode`` reading a name the filesystem spelled in bytes outside
    UTF-8 (a portable snapshot directory on a mounted volume, or one extracted
    from an
    archive with a mangled entry).  Strict made `recoverage config` raise on the
    banner line naming that directory, printing nothing at all; replace writes
    the one name as U+FFFD and the command runs.  No other character is
    affected, because UTF-8 encodes every code point there is.
    """
    _pin_utf8(sys.stdout, "replace")


def _use_utf8_stderr() -> None:
    """Make stderr carry a path the platform's code page cannot spell.

    The startup warnings embed the bind address, the CORS origins and the
    coverage source, and they are printed before `_configure_logging`
    installs the `backslashreplace` filter the log stream runs with, so a
    non-ASCII project path reached stderr unprotected there.  backslashreplace
    is the same choice `_configure_logging` makes: the warning stays readable
    and stays one line.
    """
    _pin_utf8(sys.stderr, "backslashreplace")


def _utf8_stream(stream: IO[str]) -> IO[str]:
    """Return *stream* pinned to UTF-8, or *stream* itself when it already is.

    Exported target and section names come from analyzed PE binaries, so a
    non-ASCII one reaches the writer.  ``sys.stdout`` encodes with the
    locale's preferred codec, a legacy 8-bit one under a LANG such as
    ``en_US.ISO-8859-1`` (Python's C-locale coercion covers plain
    ``LC_ALL=C``, not a locale that names a real charset): the raw write
    then raises UnicodeEncodeError part-way through the export and the file
    the user is redirecting into a spreadsheet ends up truncated.
    Re-decoding the existing buffer keeps one destination and the ``\\n``
    line terminator's "written once, natively" contract; ``errors="replace"``
    keeps a lone surrogate from the coverage document out of the crash path.  The
    caller must detach the result, since a wrapper's destructor closes the
    buffer it wraps.
    """
    # A stream that is ALREADY UTF-8 is the common case on a modern locale, and
    # it returned here unchanged with whatever error handler it was opened
    # with, so the replace the docstring promises did not apply to it.  Re-pin
    # the handler on the one branch that reuses the stream, and leave a stream
    # that needs re-encoding to the wrapper below, which replaces anyway.
    if "utf" in (getattr(stream, "encoding", None) or "").lower():
        _pin_utf8(stream, "replace")
        return stream
    buffer = getattr(stream, "buffer", None)
    if buffer is None:
        return stream
    return io.TextIOWrapper(buffer, encoding="utf-8", errors="replace", newline="")


def _checked_port(value: int | str) -> int:
    """Return *value* as a port, or raise config.ConfigError naming ``--port``.

    Two rules, and ``RECOVERAGE_PORT`` gets both, so the flag gets both too:
    one setting, two sources.  The value must be ASCII digits (typer hands the
    flag over as text for this reason — click's ``INT`` runs it through
    ``int()``, which takes digits from every Unicode Nd set and reads ``_`` as a
    separator, so ``--port 1_0`` would otherwise become port 10), and it must
    be in the port range.
    """
    if isinstance(value, str):
        try:
            port = parse_ascii_int(value)
        except ValueError as exc:
            raise config.ConfigError(f"--port: {exc}") from None
    else:
        port = value
    if not config.MIN_PORT <= port <= config.MAX_PORT:
        raise config.ConfigError(
            f"--port: {port} is not in the range {config.MIN_PORT}-{config.MAX_PORT}"
        )
    return port


class _ServeConfig(NamedTuple):
    """The settings `serve` starts with, after flags and environment merge."""

    port: int
    bind: str
    allow_remote: bool
    cors: bool
    cors_origins: list[str]
    #: What the operator actually wrote, before ``_allowed_origins`` dropped the
    #: whole list for CORS being off.  ``_cors_warnings`` needs this, not
    #: ``cors_origins``: the entry that has no effect is precisely the one that
    #: is not installed.
    cors_origins_requested: list[str]
    token: str | None
    snapshots: Path | None
    log_level: int
    max_connections: int
    client_timeout: int

    def render(self) -> dict[str, str]:
        """The one rendering of these settings, shared by the banner and config."""
        return config.active_config(
            port=self.port,
            bind=self.bind,
            allow_remote=self.allow_remote,
            cors=self.cors,
            cors_origin=self.cors_origins,
            token=self.token,
            snapshots=self.snapshots,
            log_level=self.log_level,
            max_connections=self.max_connections,
            client_timeout=self.client_timeout,
        )


def _resolve_serve_config(
    *,
    port: int | str | None = None,
    bind: str | None = None,
    allow_remote: bool | None = None,
    cors: bool | None = None,
    cors_origin: list[str] | None = None,
    token: str | None = None,
    log_level: str | None = None,
    json_output: bool = False,
) -> _ServeConfig:
    """Merge `serve`'s flags over the RECOVERAGE_* environment.

    A flag that was passed wins over the environment; a flag left at None
    takes the environment value, and the environment itself falls back to the
    documented default.  Every environment value is validated HERE, at
    startup, so a deployment typo exits 2 with the variable name instead of
    reaching socket.bind() or the auth layer.  The CORS allowlist is returned
    already normalized, so the banner, ``recoverage config`` and the value the
    request path matches against are one list.
    """
    try:
        config.check_unknown_vars()
        # Read first: whether CORS is on decides whether the allowlist is
        # installed at all, and a refused origin is a startup error (see
        # _allowed_origins), so it has to be resolved with the same cors value
        # the server will run with rather than in a second pass beside it.
        resolved_cors = config.cors() if cors is None else cors
        requested_origins = config.cors_origins() if cors_origin is None else list(cors_origin)
        # A RECOVERAGE_SNAPSHOTS that is not a directory is a startup error, not a
        # resolved path: the coverage glob matches nothing, and the dashboard
        # then serves an empty target list that reads as a healthy zero.
        config.check_snapshot_override()
        resolved = _ServeConfig(
            port=config.port() if port is None else _checked_port(port),
            # validate_bind, not the raw flag: one setting, two sources, and
            # the floor the environment gets is the flag's too.
            bind=config.bind() if bind is None else config.validate_bind(bind, "--bind"),
            allow_remote=config.allow_remote() if allow_remote is None else allow_remote,
            cors=resolved_cors,
            cors_origins=_allowed_origins(resolved_cors, requested_origins),
            cors_origins_requested=requested_origins,
            token=(
                (config.token() or None)
                if token is None
                else config.validate_token(token, "--token")
            ),
            # Read for validation only; coverage_source() resolves the value again.
            # check_snapshot_override, not snapshot_override alone: a RECOVERAGE_SNAPSHOTS naming
            # a file resolves to a path no glob can match, which serves an
            # empty target list rather than an error.
            snapshots=config.snapshot_override(),
            log_level=(
                config.log_level() if log_level is None else config.parse_log_level(log_level)
            ),
            # The transport bounds have no flag: they size a process rather
            # than select a behavior, and the flag table is the one place a
            # reader looks for what can be set, so the environment names them.
            # Read HERE so a bad value is the same exit 2 as any other.
            max_connections=config.max_connections(),
            client_timeout=config.client_timeout(),
        )
    except config.ConfigError as exc:
        _fail(f"Error: {exc}", str(exc), 2, json_output)
    return resolved


def _fail(
    human: str,
    error: str,
    exit_code: int,
    json_output: bool,
    fg: str = typer.colors.RED,
    *,
    kind: str | None = None,
    hint: str = "",
) -> NoReturn:
    """Report a failure in the caller's output mode, then exit.

    JSON mode writes ``{"error": {"kind", "message", "hint"}}`` as one stderr
    line. Text mode writes *human* to stderr and no JSON. Exit 1 is a failure
    (a missing target, a refused bind, a check below its threshold). Exit 2
    is usage, except where coverage is present but unreadable: that fault
    shares exit 2 with ``unreadable`` as its kind, so a script can tell a
    broken document from a bad flag without parsing the message. A check
    that compared sections and failed still prints the verdict document on
    stdout and does not add this envelope.
    """
    if _json_on(json_output):
        _write_error(kind or ("usage" if exit_code == 2 else "failure"), error, hint)
    else:
        _secho(human, fg=fg, err=True)
    raise typer.Exit(exit_code)


def _check_env_or_exit(*, json_output: bool = False) -> None:
    """Validate the RECOVERAGE_* environment, exiting 2 on the first bad value.

    `serve` runs the full merge through :func:`_resolve_serve_config`; the
    other commands read the environment directly (through `coverage_source`), where
    a misspelled name is a silent no-op and an empty ``RECOVERAGE_SNAPSHOTS`` escapes
    as a raw ConfigError traceback.  Both are the same fail-fast contract,
    so every command applies it before it consumes a setting.  *json_output*
    carries the command's own --json decision so the error shape matches
    every other failure of that command: a config error in JSON mode is
    still one JSON object on stderr, not a bare prose line.
    """
    try:
        config.check_unknown_vars()
        config.check_snapshot_override()
    except config.ConfigError as exc:
        _fail(f"Error: {exc}", str(exc), 2, json_output)


def coverage_source_or_exit(*, json_output: bool = False) -> Path:
    """Resolve the coverage source (project or snapshot directory), exiting 2 when broken.

    A missing ``rebrew-project.toml`` still resolves to the project via the
    shared reader.  A file that is present but not valid TOML raises from the
    shared reader; exiting here keeps that from becoming a traceback, and
    from silently reading a different project's coverage.
    """
    from rebrew.workspace import WorkspaceConfigError, WorkspaceNotFound

    try:
        return coverage_source()
    except (WorkspaceConfigError, WorkspaceNotFound) as exc:
        _fail(f"Error: {exc}", str(exc), 2, json_output)


def _load_coverage_or_exit(
    *, missing_exit_code: int, json_output: bool
) -> tuple[Mapping[str, CoverageSnapshot], tuple[tuple[str, str, str], ...]]:
    """Load every coverage document, exiting the process on failure.

    A directory with no ``coverage-*.toml`` exits with *missing_exit_code*
    (``check`` passes 2: its documented contract classifies a missing or
    unreadable coverage set as an infrastructure error, distinct from
    "coverage below threshold" = 1); sibling commands keep their historical 1.

    One ``snapshot_set`` read answers both the snapshots and the unreadable
    rows: the reader walks the whole source (a stat per document portable,
    a ``load_project_coverage`` fingerprint walk live), so a second read for
    the rows paid that walk twice per command for one build's data.
    """
    from recoverage.metrics import log_safe as _log_safe
    from recoverage.server import unreadable_rows

    _check_env_or_exit(json_output=json_output)
    p = coverage_source_or_exit(json_output=json_output)
    if config.snapshot_override() is not None and not any(p.glob(COVERAGE_GLOB)):
        _fail(
            # The fix, not only the fault: the two ways a directory comes to
            # hold no document are an unbuilt project and a wrong directory.
            f"Error: coverage not found at {p} (no coverage-*.toml there). Run "
            "'rebrew coverage export --output snapshots/' in the project, or set "
            "RECOVERAGE_SNAPSHOTS to the "
            "directory that holds the documents.",
            f"coverage not found at {p}",
            missing_exit_code,
            json_output,
        )
    try:
        snapshots, _unreadable_data, _versions = snapshot_set(p)
        if not snapshots:
            raise CoverageTomlError(f"{p}: no readable coverage targets")
    except CoverageTomlError as exc:
        # The read that raised named no rows, so the error arm re-reads for
        # them: the cold path, where a second walk costs nothing beside the
        # failure it explains.
        try:
            broken = unreadable_rows(snapshot_set(p)[1])
        except CoverageTomlError as exc2:
            # The first failure's message is in ``exc`` below; a second
            # failure here must not vanish silently, or the operator sees
            # only the generic hint for what may be a different fault
            # (the directory became unreadable between the two reads).
            _log.warning(
                "second coverage read at %s also failed (%s: %s); reporting the first failure",
                p,
                type(exc2).__name__,
                exc2,
                extra=metrics.log_fields(
                    event="second_coverage_read_failed",
                    error=f"{type(exc2).__name__}: {exc2}",
                ),
            )
            broken = []
        if broken:
            # Documents are there and none parses: "no document" and its
            # rebuild hint would send the reader after a build that already
            # ran.  Name each file and its error instead.  The JSON channel
            # keeps its message, which a script may already match on.
            lines = "\n".join(
                f"  {_log_safe(entry['file'])}: {_log_safe(entry['error'])}" for entry in broken
            )
            it = "it" if len(broken) == 1 else "them"
            _fail(
                f"Error: no coverage document in {p} could be read:\n{lines}\n"
                f"Fix the reported inputs or selected offline snapshots ({it}).",
                f"cannot read coverage: {exc}",
                2,
                json_output,
                kind="unreadable",
            )
        # rebrew's own message can already end with the advice; the hint is
        # ours to add only where the reader would not get it twice.
        hint = "" if _REBUILD_HINT in str(exc) else f" {_REBUILD_HINT}"
        _fail(
            f"Error: cannot read coverage at {p}: {exc}{hint}",
            f"cannot read coverage: {exc}",
            2,
            json_output,
            kind="unreadable",
        )
    return snapshots, _unreadable_data


def _select_targets(target: str | None, known: list[str], *, json_output: bool) -> list[str]:
    """Return the targets to operate on, validating a requested --target.

    Named apart from ``server.resolve_targets`` (the webapp's coverage+config
    merge): this one reads only the documents and validates a CLI --target
    choice.  A requested target that was never built exits 1 with a clear
    error — sibling commands must not silently succeed on a typo'd target.

    The membership test folds both sides through ``server.target_key``: a
    ``--target`` typed in a different case from the document's own id names the
    same target on a case-insensitive filesystem, and a case-exact test would
    exit 1 for a target the coverage source holds.

    What it returns on a fold is the id the DOCUMENT spells, not the one typed,
    because the caller looks that returned id up in the snapshot map
    (:func:`_get_stats` reads ``snapshots[target]``).  Every surface that
    reports it — the ``target`` field of the JSON output, the table header —
    then names the target by the id the coverage data carries, which is the one
    that names the file it came from.
    """
    from recoverage.server import target_key

    if target is None:
        return known
    if target in known:
        return [target]
    wanted = target_key(target)
    match = next((tid for tid in known if target_key(tid) == wanted), None)
    if match is None:
        _fail(
            f"Error: target {target!r} not found in coverage (have: {', '.join(known) or 'none'}).",
            f"target not found: {target!r}",
            1,
            json_output,
        )
    return [match]


@contextlib.contextmanager
def _open_targets(
    target: str | None, *, missing_exit_code: int = 1, json_output: bool = False
) -> Generator[tuple[Mapping[str, CoverageSnapshot], list[str]]]:
    """Yield the loaded documents and the targets the command operates on.

    Load, ``--target`` validation and the empty-coverage exit are one contract
    for every command that reads targets, so they are written once here.
    *missing_exit_code* is ``check``'s 2 for unreadable coverage; the siblings
    keep their historical 1.
    """
    snapshots, _unreadable_data = _load_coverage_or_exit(
        missing_exit_code=missing_exit_code, json_output=json_output
    )
    from recoverage.server import target_key, unreadable_rows

    if target is not None:
        target = unicodedata.normalize("NFC", target)
    # The requested target's comparison key once, not once per unreadable
    # row: `target_key` folds the string, and the fold is the same value on
    # every iteration.
    wanted = target_key(target) if target is not None else None
    failed = [
        row
        for row in unreadable_rows(_unreadable_data)
        if target is None or (target not in snapshots and target_key(row["target"]) == wanted)
    ]
    if failed:
        details = "; ".join(f"{row['target']}: {row['error']}" for row in failed)
        _fail(
            f"Error: coverage inputs could not be read: {details}",
            f"coverage inputs could not be read: {details}",
            2,
            json_output,
            kind="unreadable",
        )
    targets = _select_targets(target, sorted(snapshots), json_output=json_output)
    if not targets:
        # Same class as "no document": the coverage set is there and yields no
        # target, so it is the infrastructure error *missing_exit_code* names,
        # not the gate verdict the siblings report as 1.
        _fail(
            "No targets found in coverage.",
            "no targets in coverage",
            missing_exit_code,
            json_output,
            fg=typer.colors.YELLOW,
        )
    yield snapshots, targets


def _get_stats(
    snapshots: Mapping[str, CoverageSnapshot], target: str, *, json_output: bool = False
) -> dict[str, Any]:
    from recoverage.server import section_stats

    try:
        return {"target": target, **section_stats(snapshots[target])}
    except CoverageTomlError as exc:
        # A document that lists a target but cannot be walked (replaced between
        # the stat and the read) must not surface as a traceback — same
        # clean-exit contract as _select_targets.
        _fail(
            f"Error: cannot read coverage statistics for target {target!r}: {exc} {_REBUILD_HINT}",
            f"cannot read coverage statistics for target {target!r}: {exc}",
            2,
            json_output,
            kind="unreadable",
        )


def _run_regen(root: Path, *, json_output: bool = False) -> None:
    """Refresh the live project view by calling rebrew's pipeline in-process."""
    from rebrew.config import ConfigError as RebrewConfigError

    from recoverage import metrics
    from recoverage.regen import (
        RegenError,
        run_regen,
    )

    # Progress, not data: stderr, like every failure this function reports, so
    # `recoverage regen` in a pipeline and `serve --regen`'s banner keep stdout
    # for the data they do carry.  Suppressed in JSON mode: a plain-line
    # progress note on stderr would sit beside the one JSON object the
    # structured contract promises as the last stderr line.
    if not json_output:
        _secho("Refreshing live coverage...", err=True)
    try:
        return run_regen(root)
    except RebrewConfigError as e:
        # A missing or malformed rebrew-project.toml.  rebrew's load_config
        # runs before any of its own work, so the operator has to change
        # something first: the same misconfiguration (exit 2) and the same
        # bare message coverage_source_or_exit gives the read commands for
        # this exact file, instead of the class name and the regen-failed 1
        # the generic arm below reported.  The log line is suppressed in
        # JSON mode for the same reason the progress line above is: the
        # envelope `_fail` writes is the one stderr object the structured
        # contract promises, and `regen --json`'s help says so.
        if not json_output:
            _log.error(
                "Regen failed: %s: %s",
                "misconfiguration",
                type(e).__name__,
                extra=metrics.regen_log_fields("failed"),
            )
        _fail(f"Error: {e}", str(e), 2, json_output)
    except RegenError as exc:
        if not json_output:
            _log.error(
                "Regen failed: %s: %s",
                "regen error",
                type(exc).__name__,
                extra=metrics.regen_log_fields("failed"),
            )
        _fail(f"Error: {exc}", str(exc), exc.exit_code, json_output)
    except Exception as e:
        # Same clean exit-1 contract for any other in-process failure.
        message = f"rebrew regen failed: {type(e).__name__}: {e}"
        if not json_output:
            _log.error(
                "Regen failed: %s: %s",
                "internal error",
                type(e).__name__,
                extra=metrics.regen_log_fields("failed"),
            )
        _fail(f"Error: {message}", message, 1, json_output)


def _serve_regen(root: Path) -> None:
    """``serve --regen``'s startup run: the same pipeline, counted and logged.

    ``_run_regen`` is a CLI wrapper: it prints an outcome to stderr and turns
    it into an exit code, and that is the whole contract when the process ends
    at the end of the command.  ``serve --regen`` is not that — the process
    goes on to bind a listener and serve for as long as it is up, so the run
    is the only rebuild this process will ever do on its own, and it happens
    before a request, a log handler level question or a ``/api/health`` probe
    has any say in it.  Left on the bare wrapper it was invisible twice over:

    * ``metrics.REGEN`` was never opened, so ``/api/health``'s ``regen`` block
      read ``runs: 0, in_flight: 0, last_ok: null`` for the life of a server
      that had just rebuilt the whole coverage view, and a later failed
      ``POST /api/regen`` was the run count of one.  The two entry points into
      ONE pipeline disagreed about how many runs there had ever been.
    * The outcome reached the log as a bare ``Error: ...`` printed by the
      wrapper, carrying no ``event=regen`` field and no duration, so the line
      the startup path writes could not be found by the same filter the
      endpoint's own lifecycle lines answer to, and an operator pivoting from
      the ``regen`` counter had no field to pivot on.

    Both are closed here rather than inside ``_run_regen``: the standalone
    ``recoverage regen`` command prints its outcome to a terminal that reads
    one line and exits, so counting a process that is about to die would be a
    counter nothing can ever read back.  This wrapper owns the same lifecycle
    contract ``api`` applies for ``POST /api/regen`` — ``started``, then
    ``ok`` or ``failed`` with the elapsed seconds beside them, and the
    :data:`~recoverage.metrics.REGEN` counters closed on every arm — so one
    filter over ``event=regen`` finds every run this process made whichever
    endpoint started it.  It files no ``refused`` outcome, because there is no
    arm here that produces one: a second process holding the tree's regen lock
    is a refusal the endpoint can report to a caller, while at startup it is
    simply the first thing this run tried to do, and it failed.

    The exit-code contract is ``_run_regen``'s and is unchanged: the counters
    are closed on the way out, and the ``typer.Exit`` it raises still exits 2
    for a misconfiguration and 1 for a pipeline failure.  Closing them here is
    what makes the gauge honest for the rest of the process: ``in_flight`` is a
    gauge, and a startup run that left it at 1 would show a server with a
    rebuild in flight for the whole of its life, long after the pipeline had
    finished or died.
    """
    from recoverage import metrics

    started_at = clock.monotonic()

    def _elapsed() -> float:
        # ``monotonic() - started_at`` raises ``OverflowError`` when a
        # patched clock hands back an int past float range beside a
        # float start (``10**400 - 0.0``), before ``finite_elapsed_*``
        # could refuse the read and before ``finish`` could close
        # ``in_flight`` -- a gauge stranded at 1 and the wrapper's
        # ``typer.Exit`` replaced by the overflow.  ``api._clock_span``
        # guards the same subtraction for the endpoint's arms; this
        # wrapper reads its span here so all three arms close the gauge.
        try:
            return clock.monotonic() - started_at
        except OverflowError, TypeError, ValueError:
            return float("nan")

    metrics.REGEN.start()
    _log.info("Regen started from serve --regen", extra=metrics.regen_log_fields("started"))
    try:
        _run_regen(root)
    except typer.Exit:
        # Every failure arm of the wrapper has already printed its own
        # operator-facing message and picked the exit code, so this adds only
        # the counted lifecycle the operator's log aggregator reads: the run
        # happened, it did not finish, and how long it lasted before it gave
        # up.  The gauge closes here rather than in each arm so no arm can be
        # added without closing it.
        elapsed = _elapsed()
        # A wrapper exit is always a failure — the wrapper only exits non-zero
        # when run_regen raised — so this files the same `failed` outcome the
        # endpoint does, rather than a refusal it was not.
        # ``elapsed * 1000.0`` itself raises ``OverflowError`` on an int past
        # float range from a patched clock, before ``finish`` could close
        # ``in_flight``; the milliseconds go through the same
        # ``finite_duration`` refusal the counter applies (``nan`` when it
        # refuses, filed as ``last_duration_ms: None``), and the quoted
        # seconds ride the same guard so a ``%.1f`` of a broken read cannot
        # raise out of the log either.  Logging stays where ``api``'s arms
        # keep it — after the run, before the verdict — so the two entry
        # points read alike.
        metrics.REGEN.finish(False, metrics.finite_elapsed_ms(elapsed))
        shown_s = metrics.finite_elapsed_s(elapsed)
        _log.error(
            "Regen failed after %s: serve --regen did not complete",
            f"{shown_s:.1f}s" if shown_s is not None else "?s (broken clock read; decides nothing)",
            extra=metrics.regen_log_fields("failed", elapsed),
        )
        raise
    except BaseException as e:
        # Ctrl+C / SIGTERM at the terminal during `serve --regen`, or a
        # SystemExit from inside rebrew: unwinds past typer.Exit, and the
        # in_flight gauge is a gauge — nothing ever closes it, so /api/health
        # would answer regen.in_flight: 1 for the rest of this server's life.
        # Same arm api.handle_regen carries; close first, then re-raise.
        elapsed = _elapsed()
        metrics.REGEN.finish(False, metrics.finite_elapsed_ms(elapsed))
        shown_s = metrics.finite_elapsed_s(elapsed)
        _log.error(
            "Regen interrupted after %s: %s",
            f"{shown_s:.1f}s" if shown_s is not None else "?s (broken clock read; decides nothing)",
            type(e).__name__,
            extra=metrics.regen_log_fields("interrupted", elapsed),
        )
        raise
    else:
        elapsed = _elapsed()
        metrics.REGEN.finish(True, metrics.finite_elapsed_ms(elapsed))
        shown_s = metrics.finite_elapsed_s(elapsed)
        _log.info(
            "Regen completed in %s",
            f"{shown_s:.1f}s" if shown_s is not None else "?s (broken clock read; decides nothing)",
            extra=metrics.regen_log_fields("ok", elapsed),
        )


# ── Browser opener ─────────────────────────────────────────────────


# Openers exit in well under a second; the bound only guards a wedged one.
_BROWSER_OPEN_TIMEOUT_SECONDS = 10

#: Cap on abandoned wedged workers (see :func:`_webbrowser_open`).  A driver
#: stuck in a C call cannot be killed, so each abandonment strands its daemon
#: thread — and the closure holding its URL and outcome — for the life of the
#: process.  Without a bound, a caller that retries the open (an embedding
#: loop, a user re-clicking through a dead X session) accumulates one parked
#: thread per attempt forever.  Past the cap the opener refuses to spawn:
#: the driver has already wedged ``_BROWSER_WEDGED_MAX`` times, and one more
#: parked thread proves nothing the warning at the cap does not say.  The
#: count is small because a healthy driver never reaches it and a wedged one
#: is answered by the timeout warning on every attempt regardless.
_BROWSER_WEDGED_MAX = 4

#: Abandoned wedged workers still parked in ``webbrowser.open``.  A worker
#: discards itself when the call finally returns, and every entry prunes
#: finished workers, so the set holds only threads still wedged.
_WEDGED_WORKERS: set[threading.Thread] = set()
_WEDGED_WORKERS_LOCK = threading.Lock()


def _wedged_worker_count() -> int:
    """Live abandoned workers, pruning the ones that returned since."""
    with _WEDGED_WORKERS_LOCK:
        _WEDGED_WORKERS.difference_update(
            {worker for worker in _WEDGED_WORKERS if not worker.is_alive()}
        )
        return len(_WEDGED_WORKERS)


#: The in-flight ``webbrowser.open`` worker most recently spawned.  The slot
#: is taken under its lock before the thread starts, so two concurrent
#: callers cannot both claim it, and released by the worker itself — before
#: it wakes its caller — only when the call actually returns, so a caller
#: immediately followed by another open finds the slot empty rather than
#: this worker still alive in its cleanup tail.  The bound on how many
#: abandoned workers may accumulate is ``_BROWSER_WEDGED_MAX`` above; this
#: slot names the current worker, it does not refuse the next one.
_WEBBROWSER_WORKER_LOCK = threading.Lock()
_WEBBROWSER_WORKER: threading.Thread | None = None


def _webbrowser_open(url: str) -> bool:
    """``webbrowser.open`` bounded by :data:`_BROWSER_OPEN_TIMEOUT_SECONDS`.

    The stdlib call has no timeout parameter and a wedged browser driver
    (a controller waiting on a dead X session, a registered browser whose
    launcher hangs) would otherwise park the deferred-opener thread — or
    ``recoverage open`` itself — for as long as the driver waits, with no
    line saying why no browser appeared.  The call runs on a daemon worker
    joined on the clock seam (:func:`clock.wait_event`, the same seam the
    opener's own ``poll`` waits on), and a past-deadline return reads as
    "no browser launched" with a warning naming the bound.  The worker is
    a daemon thread because a driver stuck in a C call cannot be killed;
    abandoning it bounds the caller's wait, which is the observable
    contract, and the process exit reaps the thread.

    Abandonment is bounded, though: the timed-out worker is registered in
    :data:`_WEDGED_WORKERS` and discarded when the call finally returns, and
    past :data:`_BROWSER_WEDGED_MAX` live wedged workers the opener spawns
    nothing more — a retry loop against a permanently wedged driver
    otherwise strands one thread per attempt for the process's life.  The
    current worker is named in :data:`_WEBBROWSER_WORKER` from spawn until
    the call returns, so that claim is released before the caller wakes.
    """
    global _WEBBROWSER_WORKER
    if _wedged_worker_count() >= _BROWSER_WEDGED_MAX:
        _log.warning(
            "webbrowser.open(%s) not attempted: %d wedged browser workers are "
            "still parked; refusing to strand another thread",
            url,
            _BROWSER_WEDGED_MAX,
            extra=metrics.log_fields(
                event="browser_opener_wedged_cap",
                opener="webbrowser",
                url=url,
                wedged=_BROWSER_WEDGED_MAX,
            ),
        )
        return False
    done = threading.Event()
    outcome: dict[str, bool] = {}
    failure: dict[str, BaseException] = {}
    worker: threading.Thread

    def _run() -> None:
        try:
            outcome["ok"] = webbrowser.open(url)
        except BaseException as exc:  # re-raised on the caller thread below
            failure["exc"] = exc
        finally:
            # Free the slot BEFORE waking the caller: a caller that returns
            # on ``done`` and is immediately followed by another open must
            # find the slot empty, not this thread still alive in its
            # cleanup tail (which read as a wedged worker and refused the
            # launch).  The identity check keeps a worker that finishes
            # after a successor took the slot from clearing its claim.
            with _WEBBROWSER_WORKER_LOCK:
                global _WEBBROWSER_WORKER
                if _WEBBROWSER_WORKER is threading.current_thread():
                    _WEBBROWSER_WORKER = None
            done.set()
            with _WEDGED_WORKERS_LOCK:
                _WEDGED_WORKERS.discard(worker)

    with _WEBBROWSER_WORKER_LOCK:
        worker = threading.Thread(target=_run, daemon=True, name="recoverage-webbrowser-open")
        _WEBBROWSER_WORKER = worker
        worker.start()
    if not clock.wait_event(done, clock.monotonic() + _BROWSER_OPEN_TIMEOUT_SECONDS):
        with _WEDGED_WORKERS_LOCK:
            _WEDGED_WORKERS.add(worker)
        _log.warning(
            "webbrowser.open(%s) did not return within %.1fs; no browser was launched",
            url,
            float(_BROWSER_OPEN_TIMEOUT_SECONDS),
            extra=metrics.log_fields(
                event="browser_opener_timeout",
                opener="webbrowser",
                url=url,
                timeout_s=float(_BROWSER_OPEN_TIMEOUT_SECONDS),
            ),
        )
        return False
    if "exc" in failure:
        raise failure["exc"]
    return outcome.get("ok", False)


#: How long the deferred opener waits for the listener to answer before it
#: gives up, and how often it looks.  Long enough to cover a bind that lands
#: after the warmup thread has been started, short enough that a start that
#: failed does not hold the thread.
_OPEN_LISTEN_WAIT_SECONDS = 5.0
_OPEN_LISTEN_POLL_SECONDS = 0.05

#: How long `recoverage open` waits for the dashboard to accept one connection
#: before it warns that nothing is listening.  A local refusal is immediate;
#: this bounds a host that drops the packet instead.
_OPEN_PROBE_TIMEOUT_SECONDS = 1.0


def _probe_candidates(url: str) -> tuple[tuple[str, ...], int]:
    """The ``(host, port)`` a probe of *url* connects to, parsed once.

    ``localhost`` resolves through DNS and may return only ``::1`` on an
    IPv6-only host, so a literal probe address is tried directly: on an
    IPv6-only host ``localhost`` never reaches the IPv4 listener and the
    probe would report nothing listening while a server holds the port.

    A URL no probe can answer for -- a port spelling ``urlsplit`` refuses
    (``http://h:abc``, ``http://h:99999``), an IPv6 literal a document or a
    pasted banner mangled -- answers ``((), 0)``: no candidates to connect
    to, so the caller reports nothing listening instead of raising out of
    the deferred opener's thread.  ``dashboard_url`` reaches this only
    with a validated bind and port, but the opener is also handed
    whatever a caller built, and a probe that raises is a thread dying
    with a traceback for a tab that simply never opened.
    """
    try:
        parts = urlsplit(url)
        host = parts.hostname or "127.0.0.1"
        port = parts.port or _DEFAULT_HTTP_PORT
    except ValueError:
        return (), 0
    # ``dashboard_url`` spells a zone id percent-encoded (``%25eth0``, the
    # RFC 6874 URL form); the socket wants the zone itself, so decode the
    # one escape a zone id carries before connecting.
    if "%25" in host:
        host = host.replace("%25", "%")
    candidates = [host]
    if host == "localhost":
        candidates.extend(["127.0.0.1", "::1"])
    return tuple(candidates), port


def _listening(candidates: tuple[str, ...], port: int) -> bool:
    """Whether something accepts a connection on any of *candidates*.

    The per-candidate socket timeout is the time left on the probe
    deadline read from :func:`clock.monotonic`, not a fixed real second
    per candidate: a patched clock past the deadline attempts no
    candidate, and a replay stops at the same simulated instant in
    every run instead of spending a real second per address.  A
    non-finite or unreadable clock reading fails closed (no probe)
    rather than handing ``None``/``inf`` to the socket, which would
    park the opener on an unbounded connect.
    """
    try:
        deadline = float(clock.monotonic()) + float(_OPEN_PROBE_TIMEOUT_SECONDS)
    except TypeError, ValueError, OverflowError, ArithmeticError:
        return False
    if not math.isfinite(deadline):
        return False
    for candidate in candidates:
        try:
            remaining = deadline - float(clock.monotonic())
        except TypeError, ValueError, OverflowError, ArithmeticError:
            return False
        if not remaining > 0:
            return False
        try:
            with socket.create_connection(
                (candidate, port),
                timeout=remaining,
            ):
                return True
        except OSError:
            continue
    return False


def _is_listening(url: str) -> bool:
    """Whether something accepts a connection on the address *url* names."""
    candidates, port = _probe_candidates(url)
    return _listening(candidates, port)


#: How long after the listener is asked to start the opener is scheduled.  It
#: probes rather than assuming, so this only has to clear the startup banner.
_BROWSER_OPEN_DELAY_SECONDS = 0.5

#: How long an opened tab's URL is remembered so a duplicate execution
#: (a retried `recoverage open`, a timer replay past its latch, a
#: double-clicked entrypoint) converges to one tab instead of stacking
#: them. Bounded on both axes like the regen key ledger
#: (`api._REGEN_KEY_TTL_SECONDS`): the entry only has to outlive a
#: caller's retry horizon, and the count cap keeps a caller that opens
#: a fresh URL per attempt from pinning memory. Keyed by URL, never
#: process-global-forever: a later serve in this process serves a new
#: URL (its own port), and the same URL after the window opens again.
_OPENED_URL_TTL_SECONDS = 600.0
_OPENED_URL_MAX_ENTRIES = 128
_OPENED_URLS: dict[str, float] = {}
_OPENED_URLS_LOCK = threading.Lock()


def _opened_url_claim_path(url: str) -> Path | None:
    """The on-disk claim file for *url*, or None when there is no cache dir.

    One file per URL under the documents cache dir (`documents.cache_dir`):
    the in-process `_OPENED_URLS` ledger cannot see a second process, so a
    retried `recoverage open` in a fresh process re-launched a tab the
    first process had just opened -- the duplicate this file's existence
    refuses.  Keyed by a digest of the URL so the file name is bounded and
    carries no URL text.
    """
    base = cache_dir()
    if base is None:
        return None
    digest = hashlib.sha256(url.encode("utf-8")).hexdigest()[:32]
    return base / "opened-urls" / f"{digest}.claim"


def _disk_opened_url_claimed(url: str) -> bool:
    """True when a live on-disk claim for *url* exists in any process.

    The claim is the file's mtime: a claim older than the retention
    window is expired and misses (the next claim rewrites it).  A file
    that cannot be read is no claim -- the launch proceeds rather than a
    broken cache suppressing it -- and a clock reading past the file's
    stamp (a restored cache, a bad RTC) reads as expired for the same
    reason the in-process ledger drops a non-finite stamp.
    """
    path = _opened_url_claim_path(url)
    if path is None:
        return False
    try:
        stamp = path.stat().st_mtime
    except OSError:
        return False
    age = clock.wall_time() - stamp
    return math.isfinite(age) and 0.0 <= age < _OPENED_URL_TTL_SECONDS


def _sweep_expired_opened_url_claims() -> None:
    """Delete expired on-disk claims, so the ledger stays bounded.

    One file per URL ever opened would grow without bound; a claim past
    its retention window is already a miss (`_disk_opened_url_claimed`),
    so sweeping on each new claim keeps the directory at the live set.
    Best effort: an unreadable directory sweeps nothing.
    """
    base = cache_dir()
    if base is None:
        return
    directory = base / "opened-urls"
    now = clock.wall_time()
    try:
        entries = list(directory.iterdir())
    except OSError:
        return
    for entry in entries:
        try:
            stamp = entry.stat().st_mtime
        except OSError:
            continue
        age = now - stamp
        if not math.isfinite(age) or age < 0.0 or age >= _OPENED_URL_TTL_SECONDS:
            try:
                entry.unlink(missing_ok=True)
            except OSError:
                continue


def _disk_opened_url_record(url: str) -> None:
    """File *url*'s claim on disk, beside the in-process ledger entry.

    Best effort by design: a cache dir that cannot be written (a
    read-only HOME, a full disk) degrades to the in-process ledger
    alone, never to a failed launch.  The write is a create-or-rewrite
    of a fixed stamp file, so a retry converges instead of stacking.
    """
    path = _opened_url_claim_path(url)
    if path is None:
        return
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"")
        _sweep_expired_opened_url_claims()
    except OSError:
        return


def _disk_opened_url_release(url: str) -> None:
    """Forget *url*'s on-disk claim, so a retry of a failed launch relaunches."""
    path = _opened_url_claim_path(url)
    if path is None:
        return
    try:
        path.unlink(missing_ok=True)
    except OSError:
        return


def _claim_opened_url(url: str) -> bool:
    """Claim *url*'s single launch inside the retention window.

    True when this caller wins the claim and must launch; False when the
    URL was already claimed inside the window and this execution is a
    duplicate that must launch nothing a second time. The claim
    precedes the launch (check-and-set under one lock) because the
    launch is the side effect being deduplicated: a claim taken after
    it would let two racing executions both pass the check. A claim
    whose launch then fails is released by the caller, so a retry of a
    failed launch retries for real — the regen ledger's rule.

    The ledger is two-tiered: `_OPENED_URLS` dedupes threads of this
    process, and the on-disk claim (`_disk_opened_url_claimed`) dedupes
    a second process -- a retried `recoverage open` is a new process, so
    the in-process dict alone re-launched the tab.  The disk check runs
    before the in-process claim is taken, so a duplicate from any
    process launches nothing and files no entry of its own.
    """
    if _disk_opened_url_claimed(url):
        return False
    now = clock.monotonic()
    with _OPENED_URLS_LOCK:
        expired = [
            claimed
            for claimed, stamp in _OPENED_URLS.items()
            if not math.isfinite(stamp) or now - stamp >= _OPENED_URL_TTL_SECONDS
        ]
        for claimed in expired:
            del _OPENED_URLS[claimed]
        if url in _OPENED_URLS:
            return False
        metrics.evict_oldest(_OPENED_URLS, _OPENED_URL_MAX_ENTRIES)
        _OPENED_URLS[url] = now
    _disk_opened_url_record(url)
    return True


def _release_opened_url(url: str) -> None:
    """Forget *url*'s claim, so a retry of a failed launch can relaunch."""
    with _OPENED_URLS_LOCK:
        _OPENED_URLS.pop(url, None)
    _disk_opened_url_release(url)


#: The port a URL with no explicit one names, for the opener's probe: the
#: opener builds `http://host/` URLs, so http and nothing else.
_DEFAULT_HTTP_PORT = 80


def dashboard_url(bind: str, port: int) -> str:
    """The URL a browser on this host should open for a listener bound to *bind*.

    ONE rule, read by ``serve``'s opener and by ``recoverage open``, so the two
    cannot open different tabs for one configuration.

    Three cases, in order:

    * an IPv6 literal is bracketed, because ``http://::1:8001`` is not a URL
      anything parses — ``::1`` reads as a host and the trailing ``:8001`` as a
      port on a host that has neither;
    * a wildcard bind names every interface, so the browser is pointed at
      loopback, the one address each of those listeners does accept on. A host
      serving a LAN address is then opened through its own loopback copy:
      127.0.0.1 for ``0.0.0.0``, ``[::1]`` for ``::``, because an IPv6
      wildcard reaches 127.0.0.1 only where the host maps IPv4 onto IPv6
      sockets (not under ``IPV6_V6ONLY``, the BSD default);
    * any other address names exactly the interface the listener holds, so the
      browser is pointed at THAT address rather than at loopback. ``--bind
      10.0.0.5`` is a server on the LAN interface alone: loopback is another
      socket the bind never reached, so a tab opened there gets a connection
      refused from the server it was meant to show.
    """
    if config.bind_names_every_interface(bind):
        return f"http://[::1]:{port}" if ":" in bind else f"http://127.0.0.1:{port}"
    if ":" in bind:
        # An IPv6 zone id (``fe80::1%eth0``) reaches a URL through its
        # percent-encoded spelling (``%25``, RFC 6874): a bare ``%`` in a
        # bracketed host is not a valid URL escape, and browsers refuse or
        # misread it.  A bind already spelled encoded keeps one escape.
        zone = bind if "%25" in bind else bind.replace("%", "%25")
        return f"http://[{zone}]:{port}"
    return f"http://{bind}:{port}"


class _OnceLatch:
    """A claim-once latch: exactly one caller wins, ever, under any race.

    The claim and the check are one critical section because the launch it
    guards is the side effect being deduplicated: checking a flag and
    setting it in two steps lets two concurrent executions both pass the
    check and both launch.  One latch per logical operation (one per
    ``serve``), never process-global, so a later operation in the same
    process claims its own launch instead of being suppressed by the last.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._claimed = False

    def claim(self) -> bool:
        """Take the single launch if it is still unclaimed."""
        with self._lock:
            if self._claimed:
                return False
            self._claimed = True
            return True

    def release(self) -> None:
        """Give an untaken launch back, so a retry can take it again.

        The mirror of a failed launch releasing its URL claim: a claim
        whose opener never ran (cancelled after claiming, or launched
        into a headless box and reported failure) names no launched tab,
        so holding it would suppress every later retry of this serve's
        deferred opener while the URL arm beside it retries for real.
        """
        with self._lock:
            self._claimed = False


def _open_when_listening(
    url: str,
    cancelled: threading.Event | None = None,
    opened: _OnceLatch | None = None,
) -> None:
    """Open *url* only once something is accepting on the address it names.

    ``Timer.cancel`` sets the timer's event and returns; it does not wait, so a
    start that fails while the timer is already past its own check (EADDRINUSE
    from a second instance, a Ctrl+C inside the scheduling window) still ran
    this callback, and cancelling it then did nothing at all.  The tab popped
    at a port nothing would ever listen on, which is the outcome the cancel
    exists to prevent.  Asking the listener removes the guess: no answer, no
    opener, whatever order the two threads got to.

    A connect that fails is the answer to poll on, not an error to report: the
    bind has not landed yet.  The opener is one attempt at a local socket, so
    the probe closes as soon as the listener accepts it, and it probes the
    address *url* names rather than the bind address, which for a wildcard is
    not connectable.

    That probe alone cannot tell this serve's listener from a successor's:
    a callback still probing when this serve exits finds the next serve's
    listener on the port and opens a second tab for it.  *cancelled* is the
    serve's own death signal, set in its ``finally`` beside the timer cancel
    and checked on every poll, so a dead serve never opens, whichever
    listener later answers.

    *opened* is the once-only latch for this serve: claimed before the
    opener runs, so a duplicate execution of this callback (a timer
    replayed, a second thread racing the first past the probe) converges
    to one tab instead of two.  The claim precedes the launch because the
    launch itself is the side effect being deduplicated; a claim taken
    after it would still let two racing callbacks both pass the check.
    When *opened* is None the per-URL claim (`_claim_opened_url`) is the
    latch instead: a fresh latch per call deduplicated nothing, so a
    retried `recoverage open` (which defers through here when nothing is
    listening yet) stacked a tab per retry. The URL claim is bounded by
    its retention window, so a later serve in this process on a new port
    still opens, and the same URL after the window opens again — the
    per-serve latch's guarantee at a wider, retry-shaped horizon.
    """
    candidates, port = _probe_candidates(url)
    if not candidates:
        # A URL no probe can answer for (see ``_probe_candidates``): nothing
        # is listening there by construction, so the opener reports the same
        # as a listener that never answered -- at debug, like that arm --
        # rather than propagating a parse refusal out of the timer thread.
        _log.debug("no probeable address in %r; not opening a browser", url)
        return
    host = candidates[0]
    deadline = clock.monotonic() + _OPEN_LISTEN_WAIT_SECONDS
    while True:
        if cancelled is not None and cancelled.is_set():
            return
        if _listening(candidates, port):
            break
        if clock.monotonic() >= deadline:
            _log.debug("no listener on %s:%d; not opening a browser", host, port)
            return
        clock.sleep(_OPEN_LISTEN_POLL_SECONDS)
    # The listener answered, but this serve may have died while the probe
    # connected: the second check is what keeps a successor's listener from
    # releasing a tab this serve no longer owns.
    if cancelled is not None and cancelled.is_set():
        return
    # Claim the single launch before making it: the claim is one locked
    # check-and-set, so two concurrent executions cannot both win it.
    # A caller-supplied latch is one serve's; with none, the per-URL claim
    # is the latch, so a duplicate execution with no latch to share (a
    # retried `open`, a replayed deferral) still converges to one tab.
    if opened is not None:
        if not opened.claim():
            return
        if cancelled is not None and cancelled.is_set():
            opened.release()
            return
        if not open_browser(url):
            opened.release()
        return
    if not _claim_opened_url(url):
        return
    if cancelled is not None and cancelled.is_set():
        _release_opened_url(url)
        return
    if not open_browser(url):
        _release_opened_url(url)


def _windows_detach_flags() -> int:
    """Creation flags that detach an opener from this console on Windows.

    Windows has no start_new_session, so the POSIX guarantees the opener path
    relies on need their own flags: CREATE_NEW_PROCESS_GROUP keeps a console
    Ctrl+C meant for `serve` from reaching the opener (which can die before
    the browser has been handed off), and DETACHED_PROCESS keeps it off the
    parent's console.  Zero everywhere else, where start_new_session applies.
    """
    if os.name != "nt":
        return 0
    # ``getattr`` with a concrete default: these names exist only in the
    # Windows stubs, so the direct spelling needs a suppression; the
    # guarded return above means the defaults are never read.
    return int(
        int(getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
        | int(getattr(subprocess, "DETACHED_PROCESS", 0))
    )


def _kill_and_reap(proc: subprocess.Popen[bytes]) -> None:
    """Kill *proc* — on POSIX its whole session — and always reap it.

    Every opener gets its own session (start_new_session), so a terminal
    signal never reaches it: the abandonment paths must signal the process
    GROUP, not just the direct child, or an xdg-open wrapper's grandchild
    survives.  The trailing wait() reaps the child either way (setsid does
    not prevent zombies; only a wait does).  Windows has no process-group
    signal, so there only the direct child is terminated.

    Best-effort, and it never raises: both callers are error paths, one of
    them inside a daemon Timer, so a kill or wait that fails (a process that
    exited between the two calls, an EPERM from a sandbox, a wait that
    outlives its bound because the SIGKILL never landed) would otherwise
    propagate out of the handler, print an unobserved "Exception in thread"
    and leave the child unreaped — the one job this function exists to do.
    The wait is bounded for the same reason the opener's is: a kill that did
    not land must not trade a hung opener for a hung thread.
    """
    if os.name == "posix":
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError as exc:
            # The Windows arm below logs the same kill failing; the POSIX
            # arm must not silently leave a live opener whose wait then
            # times out as though the kill had landed.
            _log.warning(
                "Browser opener pid %s could not be killed: %s",
                proc.pid,
                exc,
                extra=metrics.log_fields(
                    event="browser_opener_kill_failed",
                    pid=proc.pid,
                    error=f"{type(exc).__name__}: {exc}",
                ),
            )
    else:
        try:
            proc.kill()
        except OSError as exc:
            _log.warning(
                "Browser opener pid %s could not be killed: %s",
                proc.pid,
                exc,
                extra=metrics.log_fields(
                    event="browser_opener_kill_failed",
                    pid=proc.pid,
                    error=f"{type(exc).__name__}: {exc}",
                ),
            )
    try:
        # On the clock seam, not a bare ``proc.wait``: a real-duration wait
        # parks for the wall-clock interval however a replay's clock is
        # driven, so the reap past SIGKILL was the one wait in this module
        # a patched clock could not end -- see ``clock.poll``.
        if not clock.poll(proc, _BROWSER_OPEN_TIMEOUT_SECONDS):
            raise subprocess.TimeoutExpired(
                proc.args if isinstance(getattr(proc, "args", None), (str, list)) else (),
                _BROWSER_OPEN_TIMEOUT_SECONDS,
            )
    except subprocess.TimeoutExpired:
        _log.warning(
            "Browser opener pid %s did not exit within %.1fs of SIGKILL; leaving it unreaped",
            proc.pid,
            float(_BROWSER_OPEN_TIMEOUT_SECONDS),
            extra=metrics.log_fields(
                event="browser_opener_reap_timeout",
                pid=proc.pid,
                timeout_s=float(_BROWSER_OPEN_TIMEOUT_SECONDS),
            ),
        )
    except OSError as exc:
        _log.warning(
            "Browser opener pid %s could not be reaped: %s",
            proc.pid,
            exc,
            extra=metrics.log_fields(
                event="browser_opener_reap_failed",
                pid=proc.pid,
                error=f"{type(exc).__name__}: {exc}",
            ),
        )


def _open_and_reap(url: str, args: list[str]) -> bool:
    """Launch the opener for *url* fire-and-forget and still reap it.

    Returns whether a browser was actually launched: True once Popen has
    returned (the child exists), and otherwise whatever the webbrowser
    fallback reported, so the caller with an exit code to set (`open`) does
    not report success on a headless box where nothing was launched.

    Detaching (setsid, or the Windows creation flags) does NOT keep a child
    from becoming a zombie —
    only a wait() does, and nothing else ever waits on these openers.  The
    wait is bounded so a hung opener cannot stall serve startup; past the
    deadline it is killed and reaped.

    Once Popen has returned, the child exists and every later failure must go
    through :func:`_kill_and_reap`: a wait() that raises anything other than
    TimeoutExpired (a signal, an OSError) would otherwise take the same branch
    as a failed Popen and leave the opener unreaped and possibly still
    running.
    """
    try:
        # creationflags is keyword-only in typeshed's Popen overloads, so the
        # conditional-kwargs splat below (``**{...} if nt else {}``) does not
        # match any overload.  Pass it explicitly on Windows and omit it
        # elsewhere, where a non-zero value would raise ValueError.
        if os.name == "nt":
            proc = subprocess.Popen(
                args,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                shell=False,
                creationflags=_windows_detach_flags(),
            )
        else:
            proc = subprocess.Popen(
                args,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                shell=False,
                start_new_session=True,
            )
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        # Expected on minimal installs (no xdg-open/open); say why before
        # falling back — "no browser ever appeared" must be diagnosable from
        # the log alone instead of failing silently.
        _log.warning(
            "Browser opener %s failed to start (%s: %s); falling back to webbrowser",
            args[0],
            type(exc).__name__,
            exc,
            extra=metrics.log_fields(
                event="browser_opener_start_failed",
                opener=args[0],
                error=f"{type(exc).__name__}: {exc}",
            ),
        )
        if not _webbrowser_open(url):
            _log.warning(
                "webbrowser.open(%s): no usable browser found",
                url,
                extra=metrics.log_fields(
                    event="browser_opener_not_found",
                    opener="webbrowser",
                    url=url,
                ),
            )
            return False
        return True
    try:
        # Bounded on the clock seam for the same reason as the reap in
        # ``_kill_and_reap``: the deadline is read off ``clock.monotonic``
        # and the process is parked in slices, so a driven clock ends the
        # wait at the same simulated instant in every run.
        if not clock.poll(proc, _BROWSER_OPEN_TIMEOUT_SECONDS):
            raise subprocess.TimeoutExpired(
                proc.args if isinstance(getattr(proc, "args", None), (str, list)) else (),
                _BROWSER_OPEN_TIMEOUT_SECONDS,
            )
    except subprocess.TimeoutExpired:
        _kill_and_reap(proc)
    except BaseException as exc:
        # KeyboardInterrupt (Ctrl+C in the terminal running serve) reaches
        # here too: the child exists and must be killed/reaped on that path
        # exactly as on a wait failure, or it survives unreaped past the
        # interrupt. _kill_and_reap never raises, so re-raising after it
        # preserves the interrupt instead of swallowing it.
        if not isinstance(exc, (OSError, subprocess.SubprocessError)):
            _kill_and_reap(proc)
            raise
        _log.warning(
            "Browser opener %s wait failed (%s: %s); killing and reaping it",
            args[0],
            type(exc).__name__,
            exc,
            extra=metrics.log_fields(
                event="browser_opener_wait_failed",
                opener=args[0],
                error=f"{type(exc).__name__}: {exc}",
            ),
        )
        _kill_and_reap(proc)
    return True


def open_browser(url: str) -> bool:
    """Hand *url* to the platform opener; return whether one was launched.

    The three systems that need a command of their own are named; every other
    POSIX host takes ``xdg-open`` too, rather than dropping to
    ``webbrowser``.  The old table keyed the POSIX arm on ``system == "Linux"``,
    so a FreeBSD, OpenBSD, NetBSD, Solaris or illumos host — none of which this
    package claims, but none of which needs a stranger to install a browser
    driver to read a dashboard — silently lost the detached-session opener and
    went through ``webbrowser.open`` instead, which neither detaches nor reaps.
    ``xdg-open`` is the freedesktop.org opener and ships on those systems, so
    the capability is the same one Linux has, and the OS NAME is the wrong test
    for it.

    Windows keeps its own spelling because ``cmd /c start`` is the only one
    there, and macOS keeps ``open`` because that is the name of its own
    LaunchServices client (and ``xdg-open`` is absent).  Anything that is not
    POSIX at all — a Java/Jython host, a bare ``sys.platform`` this tree does
    not name — still falls through to ``webbrowser``, which is the answer for a
    host with no shell convention of its own.
    """
    system = platform.system()
    if system == "Darwin":
        return _open_and_reap(url, ["open", url])
    if system == "Windows":
        # ``cmd /c start`` re-parses its tail as a ``cmd`` line, so a URL
        # carrying ``&`` or ``|`` at quote-depth zero breaks out into a
        # second command.  ``dashboard_url`` spells a validated bind and an
        # int port, so the URL it builds cannot carry one today -- but
        # ``open_browser`` is the one opener every caller shares, so the
        # quoting lives here rather than at each caller: ``""`` around the
        # URL makes ``cmd`` read it as one argument (its quote toggling
        # holds ``&``/``|`` inside), and an embedded quote is REFUSED
        # outright instead of escaped.  ``cmd`` has no escape for a quote
        # inside a quoted token -- each ``"`` just toggles its depth, and
        # :func:`subprocess.list2cmdline`'s backslash-escaping is invisible
        # to it -- so no spelling of an embedded quote keeps the rest of
        # the URL inside the token.  A CR/LF is the same refusal: it ends
        # the ``cmd`` line wherever the toggling left it.
        if '"' in url or any(ord(char) < 0x20 for char in url):
            _log.warning(
                "Browser opener refused a URL carrying a quote or control "
                "character: no browser was launched",
                extra=metrics.log_fields(
                    event="browser_opener_url_refused",
                    opener="cmd /c start",
                ),
            )
            return False
        return _open_and_reap(url, ["cmd", "/c", "start", "", f'"{url}"'])
    if os.name == "posix":
        return _open_and_reap(url, ["xdg-open", url])
    try:
        return _webbrowser_open(url)
    except Exception as exc:  # browser drivers raise driver errors, not a bool
        _log.warning(
            "webbrowser.open(%s) raised %s: %s; no browser was launched",
            url,
            type(exc).__name__,
            exc,
            extra=metrics.log_fields(
                event="browser_opener_failed",
                opener="webbrowser",
                url=url,
                error=f"{type(exc).__name__}: {exc}",
            ),
        )
        return False


# ── Commands ───────────────────────────────────────────────────────


def _allowed_origins(cors: bool, requested: list[str]) -> list[str]:
    """The allowlist `serve` installs, from the origins the operator asked for.

    ONE resolution for the banner and for ``recoverage config``, so the value
    an operator checks is the value the server matches against: a default port
    is dropped, the host is lowercased, and an entry that cannot normalize is
    refused rather than stored.  A stored "" would match every unparsable
    request Origin and echo it back as Access-Control-Allow-Origin.

    A refused entry is a startup error, not a warning, and the same way for
    the flag and the variable: the operator wrote an origin that no browser
    can send, so the server would come up with an allowlist one entry short of
    what was asked for and refuse exactly the reads that entry was meant to
    allow.  The refusal happens while CORS is on, because that is the only
    case where the entry would have been installed; with CORS off the
    allowlist is unused and ``serve`` already says the origins do nothing.
    """
    from recoverage.server import normalize_origin

    if not cors:
        return []

    allowed: list[str] = []
    for origin_url in requested:
        normalized = normalize_origin(origin_url) if _is_browser_origin(origin_url) else ""
        if not normalized:
            raise config.ConfigError(
                f"origin {origin_url!r} is not a URL the browser could send: "
                "expected scheme://host[:port], with no userinfo, path or whitespace"
            )
        allowed.append(normalized)
    return allowed


#: Schemes an Origin header can carry.  A browser serializes the origin's scheme
#: verbatim, so anything else is a value no browser sends.
_ORIGIN_SCHEMES = frozenset({"http", "https"})


def _is_browser_origin(value: str) -> bool:
    """Whether *value* is shaped like an Origin header a browser would send.

    Stricter than :func:`recoverage.server.normalize_origin`, which is built to
    READ whatever arrives on a request: it drops a path, drops a query, and
    synthesizes a scheme for a bare host, so it accepts values no browser can
    emit.  Validating an operator's allowlist through it would store a different
    entry than the one written, and the operator would not learn that until a
    request they expected to be allowed was refused.
    """
    if any(ch.isspace() for ch in value):
        return False
    # An invisible character (BOM, zero-width space/joiners, word joiner) is
    # not whitespace to ``str.isspace()`` and not a C0/C1 control, so the
    # arms above let ``https://x.example\ufeff`` through as a hostname no
    # browser ever sends: ``urlsplit`` keeps it in ``parts.hostname``, the
    # entry installs, and it matches nothing — the allowlist comes up an
    # entry short exactly as a refused entry would, except silently.
    # Same invisible set ``config`` refuses on a token or bind address.
    if any(ch in "\ufeff\u200b\u200c\u200d\u2060" for ch in value):
        return False
    if any(ch in value for ch in ("@", "\\", "%")) or any(
        ord(ch) < 32 or 127 <= ord(ch) <= 159 for ch in value
    ):
        return False
    try:
        parts = urlsplit(value)
    except ValueError:
        return False
    if parts.scheme not in _ORIGIN_SCHEMES:
        return False
    if parts.path or parts.query or parts.fragment:
        return False
    if not parts.netloc or parts.username is not None or parts.password is not None:
        return False
    try:
        _ = parts.port
    except ValueError:
        return False
    return bool(parts.hostname)


def _remote_bind_gate(bind: str, allow_remote: bool, token: str | None = None) -> str | None:
    """The refusal a network bind earns without the acknowledgment, else None.

    Shared by `serve` and `recoverage config`, because a preflight that
    answered "this configuration is fine" for a bind `serve` exits 1 on is
    worse than no preflight: the operator deploys on the strength of the
    green run and the server never comes up.

    NOTE: "::" is the IPv6 wildcard (binds every interface) and must NOT be
    treated as loopback, or `--bind ::` would silently expose the
    unauthenticated API without the acknowledgment.

    A remote bind also requires a token: ``--allow-remote`` only confirms the
    operator wants the traffic, not that it is safe unauthenticated.  Without
    that pairing every host on the network reads project sources, original
    binaries, hex bytes and disassembly.
    """
    from recoverage.server import LOOPBACK_HOSTS

    if bind in LOOPBACK_HOSTS:
        return None
    if not allow_remote:
        return (
            f"--bind {bind} exposes the unauthenticated recoverage API (including raw "
            "binary bytes and disassembly) to every reachable host on the network. "
            "Pass --allow-remote (or RECOVERAGE_ALLOW_REMOTE=1) to confirm you want this."
        )
    if not token:
        return (
            f"--bind {bind} with --allow-remote exposes the recoverage API "
            "unauthenticated to every reachable host on the network, including "
            "raw binary bytes and disassembly. "
            "Pass --token (or RECOVERAGE_TOKEN) to require authentication, "
            "or bind a loopback address (127.0.0.1) instead."
        )
    return None


def _cors_warnings(cors: bool, requested: list[str]) -> list[str]:
    """The CORS settings that will not do what was written, as warnings.

    Neither is fatal: both combinations start a server, and each is a
    configuration the operator can only discover from a browser that refuses
    the read.  Returned rather than printed so `serve` and
    `recoverage config` warn from one rule.

    *requested* is what the operator wrote, not the installed allowlist: the
    entry that has no effect without ``--cors`` is by definition the one
    ``_allowed_origins`` did not install, so passing the installed list would
    make this warning unreachable.

    Each line names BOTH spellings of the setting, because the rule does not
    know which one supplied it: a unit file or a container spec spells the pair
    as ``RECOVERAGE_CORS`` and ``RECOVERAGE_CORS_ORIGIN``, and a warning that
    read as a flag would send that operator to argv for a value that belongs in
    the environment they configured.
    """
    warnings: list[str] = []
    if cors and not requested:
        warnings.append(
            "warning: --cors without --cors-origin allows no cross-origin reads "
            "(Access-Control-Allow-Origin: * is no longer emitted). "
            "Add --cors-origin URL for each origin you want to allow, or list them "
            "comma-separated in RECOVERAGE_CORS_ORIGIN."
        )
    if requested and not cors:
        warnings.append(
            "warning: --cors-origin has no effect without --cors: "
            "CORS processing is disabled, so "
            f"{_counted(len(requested), 'origin was', 'origins were')} dropped. "
            "Pass --cors, or set RECOVERAGE_CORS=1, to enable it."
        )
    return warnings


def _snapshot_warnings(db: Path | None) -> list[str]:
    """The coverage source this process will read nothing from, as warnings.

    Not fatal, and deliberately not the same rule as
    :func:`config.check_snapshot_override`: a directory that does not exist yet is a
    normal state for a checkout that has not been built, while one that is a
    file can never hold documents and is refused before the listener binds.
    What both share is the consequence, and it is silent: ``db_target_ids``
    answers an empty list for an absent or empty directory, so the dashboard
    renders zero targets and every served figure reads as a healthy zero. The
    likeliest cause is a service started from a directory that is not the
    project root (``RECOVERAGE_SNAPSHOTS`` names the right one), and the only clue
    today is a map with nothing on it.

    Returned rather than printed so ``serve`` and ``recoverage config`` warn
    from one rule, and so a preflight reports what ``serve`` will do.

    A path the project config cannot resolve to is not warned about here: the
    request path already answers it as a 503 naming the file, and this runs
    before any of that.
    """
    if db is None:
        return []
    # One stat decides all three arms: exists()+is_dir() paid two syscalls
    # for one fact, and a path replaced between them could still be misread.
    try:
        is_dir = stat.S_ISDIR(db.stat().st_mode)
    except FileNotFoundError:
        return [f"warning: the snapshot directory {db} does not exist; check RECOVERAGE_SNAPSHOTS."]
    except OSError as exc:
        # A permission loss (or another stat failure) is not a missing
        # directory: naming it "does not exist" sends the operator to fix
        # the path spelling when the path is right and unreadable.
        return [
            (
                f"warning: the snapshot directory {db} cannot be read "
                f"({type(exc).__name__}: {exc}); check its permissions and RECOVERAGE_SNAPSHOTS."
            )
        ]
    if is_dir and not any(db.glob(COVERAGE_GLOB)):
        return [f"warning: no coverage-*.toml in {db}; check RECOVERAGE_SNAPSHOTS."]
    return []


def _ack_warnings(bind: str, allow_remote: bool) -> list[str]:
    """The network acknowledgment that will not do what was written.

    The counterpart of :func:`_remote_bind_gate`, which refuses a remote bind
    nobody acknowledged. This is the other direction, and it cannot be fatal:
    a loopback bind is the safe one, so the server still starts and still
    serves. But the operator who exported the acknowledgment expected a
    reachable dashboard and has a loopback-only one, and the only clue is a
    connection refused from the machine they were serving.

    Returned rather than printed so ``serve`` and ``recoverage config`` warn
    from one rule, and so the preflight says what ``serve`` will say.
    """
    from recoverage.server import LOOPBACK_HOSTS

    if allow_remote and bind in LOOPBACK_HOSTS:
        return [
            (
                f"warning: --allow-remote is set but --bind {bind} is a loopback address, "
                "so the dashboard is reachable only from this machine. Bind an interface "
                "address (0.0.0.0 for every interface) to serve the network, in the flag "
                "or as RECOVERAGE_BIND=0.0.0.0."
            )
        ]
    return []


def _stop_signals() -> list[Any]:
    """The signals serve stops on: SIGTERM, plus SIGBREAK where it exists."""
    return [getattr(signal, name) for name in ("SIGTERM", "SIGBREAK") if hasattr(signal, name)]


#: Set for the length of ``serve``'s cleanup tail (see ``_defer_signals``).
#: The stop arm consults it and stands down instead of raising, which is
#: what makes a stop delivered to another thread during the tail harmless:
#: a blocked mask on the main thread cannot stop the kernel delivering a
#: process-directed signal to an unblocked sibling (the warmup thread, a
#: request handler), and CPython runs the tripped Python handler on the
#: main thread at the next bytecode regardless of that mask.
_STOP_DEFERRED = threading.Event()


def _defer_signals() -> None:
    """Defer the stop signals until :func:`_resume_signals`.

    ``serve``'s finally calls this before restoring the stop handler: while
    that handler is still installed, a second SIGTERM/SIGBREAK would raise
    KeyboardInterrupt from inside the restore and abort the rest of the
    finally (watcher stopped, opener cancelled, warmup joined). SIGINT is
    blocked beside them: it needs no installed handler to raise
    KeyboardInterrupt, so a second Ctrl+C anywhere in the tail aborted it
    the same way. Two halves make the tail atomic against delivery:

    - ``_STOP_DEFERRED`` is set first, and the stop arm stands down while
      it is set. Blocking alone does not hold this: ``pthread_sigmask``
      blocks only the calling thread, while a process-directed stop may
      deliver to any thread whose mask leaves it open -- the warmup thread
      is unblocked and alive until its join in the tail -- and CPython
      executes the tripped Python handler on the main thread at the next
      bytecode whatever the main thread's mask says. The arm consuming
      the trip without raising is what covers that delivery; a stop
      already being honoured by this exit needs no second raise.
    - The main thread then also blocks the stop signals, holding a
      main-thread delivery pending until the tail has run; it then
      delivers at the restored disposition to a ``serve`` already leaving.

    No-op mask half where the platform has no ``pthread_sigmask``
    (Windows): there a second Ctrl+C during cleanup simply re-enters the
    same unwind, which the ``finally`` below still bounds, and the flag
    above covers the SIGTERM/SIGBREAK arm itself.
    """
    _STOP_DEFERRED.set()
    pthread_sigmask = getattr(signal, "pthread_sigmask", None)
    if pthread_sigmask is None:
        return
    blocked = [*_stop_signals(), signal.SIGINT]
    pthread_sigmask(signal.SIG_BLOCK, blocked)


def _resume_signals() -> None:
    """Undo :func:`_defer_signals`; see its docstring for the pending case."""
    pthread_sigmask = getattr(signal, "pthread_sigmask", None)
    if pthread_sigmask is not None:
        blocked = [*_stop_signals(), signal.SIGINT]
        pthread_sigmask(signal.SIG_UNBLOCK, blocked)
    _STOP_DEFERRED.clear()


def _stop_on_sigterm() -> Callable[[], None]:
    """Stop on SIGTERM the way Ctrl+C stops; return the restore callable.

    Ctrl+C is the documented way to stop the dashboard, but a deployment does
    not press it: ``systemctl stop``, ``docker stop`` and a pod eviction all
    send SIGTERM, whose default disposition terminates the process where it
    stands. The accept loop never unwinds, the ``finally`` in ``serve`` never
    runs, and every request in flight is cut mid-body with no log line and no
    stop record.

    Raising :class:`KeyboardInterrupt` from the handler is the whole fix. A
    signal is delivered on the main thread, which is the thread inside
    ``bottle_app.run``, so ``serve``'s existing ``except KeyboardInterrupt``
    and ``finally`` cover the stop exactly as they cover the keystroke: the
    same quiet exit, the same cancelled deferred opener.

    Windows has no SIGTERM a handler can ever see: ``os.kill`` with anything
    but CTRL_C_EVENT/CTRL_BREAK_EVENT calls TerminateProcess, and a service
    stop there arrives as CTRL_BREAK_EVENT (SIGBREAK), whose default
    disposition is the same abrupt kill. So SIGBREAK is the Windows arm of
    the same rule, installed only where the constant exists; Ctrl+C is left to
    the interpreter on both.

    SIGINT is left to the interpreter, which already raises here. The
    returned callable puts back whatever handlers were installed before, so a
    test or an embedding caller is not left running under this one.

    A restore writes only a disposition this install still owns. Each arm
    carries, on the handler function itself, the disposition it displaced
    (``_recoverage_displaced``); when a second install replaces the first,
    its displaced disposition is the first arm. Restoring the first while
    the second is live splices the first out of that chain (the second arm
    now names what the first displaced), and restoring the second first
    hands the live disposition straight back to the first arm. Either order
    ends at the original disposition, and a restore run twice is a no-op:
    the second run finds its arm neither live nor chained. No module-level
    container holds the installs, so there is no registry to bound.
    """
    signums = [getattr(signal, name) for name in ("SIGTERM", "SIGBREAK") if hasattr(signal, name)]
    if not signums:
        return lambda: None

    def raise_interrupt(signum: int, frame: object) -> None:
        # While serve's cleanup tail runs the stop is already being
        # honoured by this exit: consume the trip without raising (see
        # _defer_signals for the cross-thread delivery this covers).
        if _STOP_DEFERRED.is_set():
            return
        raise KeyboardInterrupt

    # One handler and one mutable cell PER SIGNUM. A cell shared across
    # signums is overwritten by the second install arm (SIGBREAK's getsig-
    # nal replaces SIGTERM's displaced value), so restoring SIGTERM then
    # reinstalls the SIGBREAK disposition this install displaced -- on a
    # platform with both signals, one install/restore left SIGTERM pointing
    # at the other signal's handler. Each cell is shared only between this
    # install's restore and the handler of the NEXT install on the SAME
    # signum: the next install reads the cell to learn the disposition it
    # displaced, so a splice by an outer restore is visible to it without
    # any registry.
    arms: dict[int, tuple[Any, list[Any]]] = {}

    for signum in signums:
        cell: list[Any] = [signal.getsignal(signum)]

        def arm(signum: int, frame: object) -> None:
            if _STOP_DEFERRED.is_set():
                return
            raise KeyboardInterrupt

        arm_handler: Any = arm
        arm_handler._recovery_displaced = cell
        arms[signum] = (arm_handler, cell)
        try:
            signal.signal(signum, arm_handler)
        except BaseException:
            # A later arm refusing (off the main thread, Windows refusing
            # SIGBREAK) must not strand the arms already spliced in: their
            # restore is unreachable (no callable is returned), so the
            # first signum keeps raising KeyboardInterrupt into whatever
            # runs next in this process. Roll them back through the same
            # splice restore, then re-raise.
            for _signum, (_handler, _cell) in arms.items():
                if _signum == signum:
                    continue
                if signal.getsignal(_signum) is _handler:
                    signal.signal(_signum, _cell[0])
            raise

    def restore() -> None:
        # signal.signal returns the handler it displaced; the callable handed
        # back says nothing, and serve's finally only calls it.
        #
        # Every arm is attempted and a refusal is logged, never raised: the
        # one caller is serve's cleanup tail, whose ``finally`` resumes the
        # deferred signals around this call — a ``ValueError`` raised here
        # (a restore run off the main thread, where ``signal.signal``
        # refuses) would skip ``_resume_signals`` and strand the stop
        # signals blocked with ``_STOP_DEFERRED`` set for the rest of the
        # process, beside abandoning every arm after the one that refused.
        # A handler left installed is at least visible (and still only
        # raises KeyboardInterrupt, the honest stop), while the blocked
        # mask it strands is the silent half of the failure.
        for signum, (raise_interrupt, displaced) in arms.items():
            try:
                _restore_arm(signum, raise_interrupt, displaced)
            except BaseException as exc:
                _log.warning(
                    "could not restore the previous handler for signal %s (%s: %s); "
                    "the stop handler stays installed for this process",
                    signum,
                    type(exc).__name__,
                    exc,
                    extra=metrics.log_fields(
                        event="stop_handler_restore_failed",
                        signum=signum,
                        error=f"{type(exc).__name__}: {exc}",
                    ),
                )

    def _restore_arm(signum: int, raise_interrupt: Any, displaced: list[Any]) -> None:
        live = signal.getsignal(signum)
        if live is raise_interrupt:
            signal.signal(signum, displaced[0])
            return
        # Not live: another install's arm is. Walk its displaced chain
        # for ours and splice us out, so that arm's restore lands on
        # what we displaced rather than on this dead handler.
        node: Any = live
        seen: set[int] = set()
        while callable(node) and id(node) not in seen:
            seen.add(id(node))
            link = getattr(node, "_recovery_displaced", None)
            if link is None:
                break
            if link[0] is raise_interrupt:
                link[0] = displaced[0]
                break
            node = link[0]

    return restore


def _configure_logging(level: int) -> None:
    """Route the root logger to stderr at *level* (delegates to the leaf).

    The handler, formatter, filter and layout live in
    :mod:`recoverage.logging_setup`, beside ``clock``/``metrics``, so the ops
    worker renders the same lines without importing this module (the edge that
    made the package graph cyclic).  Kept under this name because ``serve``,
    the ops-logging callback and the tests reach it here.
    """
    _logging_setup.configure_root_logging(level)


def _echo_banner(
    url: str,
    listen_url: str,
    assets: Path,
    coverage: Path,
    active: Mapping[str, str],
    cors: bool,
) -> None:
    """Print the startup banner on stdout, once the listener holds its port.

    The caller publishes *active* through ``server.configure_startup`` before
    calling, so the banner and ``/api/health`` carry the same rendered
    values.  Kept apart from ``serve`` so the banner is one callable rather
    than nine echoes interleaved with the listener setup.
    """
    typer.echo(f"Serving coverage dashboard at {url}")
    # The listener's own address only where it differs from the URL above (a
    # wildcard bind, which the browser reaches through loopback): on the
    # default bind the two lines printed one address twice.
    if listen_url != url:
        typer.echo(f"  Listening on: {listen_url}")
    typer.echo(f"  Assets: {assets}")
    typer.echo(f"  Coverage: {coverage}")
    typer.echo("  Config: " + " ".join(f"{key}={value}" for key, value in active.items()))
    if cors:
        typer.echo("  CORS: enabled")
    typer.echo("  Regen: POST /api/regen or click Regenerate in the dashboard")
    typer.echo("  Stop: Ctrl+C, or SIGTERM (systemctl stop, docker stop)")


@app.command()
def serve(
    # Every option backed by a RECOVERAGE_* variable defaults to None so "not
    # passed on the command line" stays distinguishable from a passed value,
    # and the environment supplies the default for it.  A flag always wins over
    # the environment.  (The three that default to False are the flags with no
    # variable: --no-open, --regen and --no-color, whose "off" is the absence
    # of a pass.)
    # (min/max moved into the config module: the range check has to run for
    # an env-provided port too, or an out-of-range value reaches socket.bind()
    # and surfaces as a raw OverflowError after the banner has printed.)
    port: str | None = typer.Option(
        None,
        "--port",
        "-p",
        metavar="PORT",
        help=f"Port to serve on, 0-65535 (0 binds a free port the OS picks and "
        f"reports in the banner; default: {config.DEFAULT_PORT}; env: RECOVERAGE_PORT)",
    ),
    bind: str | None = typer.Option(
        None,
        "--bind",
        metavar="ADDRESS",
        help=f"Interface to bind to (default: {config.DEFAULT_BIND}; use 0.0.0.0 for LAN; "
        "env: RECOVERAGE_BIND)",
    ),
    allow_remote: bool | None = typer.Option(
        None,
        "--allow-remote/--no-allow-remote",
        help="Required with a non-loopback --bind: acknowledge that the API "
        "(including raw binary bytes) is exposed on the network; a remote bind "
        "also requires --token (env: RECOVERAGE_ALLOW_REMOTE)",
    ),
    no_open: bool = typer.Option(False, "--no-open", help="Do not open a browser automatically"),
    regen: bool = typer.Option(
        False, "--regen", help="Refresh the live coverage view before starting"
    ),
    cors: bool | None = typer.Option(
        None,
        "--cors/--no-cors",
        help="Enable CORS processing (allowlisted origins only; env: RECOVERAGE_CORS)",
    ),
    cors_origin: list[str] | None = typer.Option(
        None,
        "--cors-origin",
        metavar="ORIGIN",
        help="Origin URL allowed to read the API cross-origin (repeatable, "
        "e.g. http://localhost:5173; env: RECOVERAGE_CORS_ORIGIN, comma-separated)",
    ),
    token: str | None = typer.Option(
        None,
        "--token",
        metavar="TOKEN",
        help="Require this bearer token for every request (Authorization: Bearer <token>, "
        "?token=, or open the dashboard as /?token=<token> (or /potato?token=<token>) "
        "to set the browser cookie; env: RECOVERAGE_TOKEN, which keeps the token out "
        "of the process listing). An empty value turns auth off; one carrying "
        "whitespace is refused, because a trimmed request header cannot present it",
    ),
    log_level: str | None = typer.Option(
        None,
        "--log-level",
        metavar="LEVEL",
        help=f"Log threshold (default: {logging.getLevelName(config.DEFAULT_LOG_LEVEL)}; any name "
        "or number logging knows, e.g. DEBUG, INFO, WARN, WARNING, ERROR, CRITICAL; "
        "env: RECOVERAGE_LOG_LEVEL)",
    ),
    no_color: bool = _no_color_option(),
) -> None:
    """Start the recoverage dashboard server.

    Every setting flag also reads a RECOVERAGE_* environment variable, used as
    its default: RECOVERAGE_PORT, RECOVERAGE_BIND, RECOVERAGE_ALLOW_REMOTE,
    RECOVERAGE_CORS, RECOVERAGE_CORS_ORIGIN, RECOVERAGE_TOKEN,
    RECOVERAGE_LOG_LEVEL and RECOVERAGE_SNAPSHOTS (an explicit portable snapshot
    directory, instead of resolving rebrew-project.toml from the working directory, and
    read by every command rather than by serve alone), plus
    RECOVERAGE_MAX_CONNECTIONS and RECOVERAGE_CLIENT_TIMEOUT, which size the
    transport rather than select a behavior and so have no flag.

    --no-open, --regen and --no-color are the three flags with no variable,
    because a service that wants the browser or a rebuild asks for it in argv,
    not in the environment, and the colour opt-out is the unprefixed NO_COLOR
    convention rather than a RECOVERAGE_* name.

    A flag always wins over the environment; an unrecognised RECOVERAGE_*
    name is a startup error, and so is a value that is not a valid port,
    boolean, log level, CORS origin a browser could send, or (for every
    setting but the token) a non-empty string.

    Exits 2 for any of those, before the listener binds. Exits 1 when --bind
    names a non-loopback address without --allow-remote, or with
    --allow-remote but without --token (the refusal and the
    firewall warning go to stderr) or when the port is already taken, and 0 on
    Ctrl+C. serve takes no --json flag of its own: a global -o json turns
    its startup refusals into the stderr error envelope, not JSON results.
    recoverage config runs the same checks and ends the same way, so a
    deployment can preflight this configuration. It reads the environment
    only and takes none of these flags, so it preflights a deployment that
    sets RECOVERAGE_*; one that passes these flags in argv is checked when it
    starts.
    """
    import recoverage.server as _server
    from recoverage._paths import project_dir as _project_dir
    from recoverage.devserver import (
        _KeepAliveRequestHandler,
        _server_class_for,
        configure_transport,
        on_listening,
        resolve_listen_port,
    )
    from recoverage.server import LOOPBACK_HOSTS, assets_dir
    from recoverage.webapp import app as bottle_app

    # The banner echoes the assets and coverage source, and the warnings
    # below quote the bind address, the origins and the coverage source, all
    # before _configure_logging installs the log stream's own codec. A project
    # under a non-ASCII path is a name a Windows code page cannot spell, so pin
    # both streams before anything prints rather than after.
    _use_utf8_stdout()
    _use_utf8_stderr()

    resolved = _resolve_serve_config(
        port=port,
        bind=bind,
        allow_remote=allow_remote,
        cors=cors,
        cors_origin=cors_origin,
        token=token,
        log_level=log_level,
    )
    bind = resolved.bind
    # --port 0 asks the OS for a free port. Resolve it here, before anything
    # prints or binds, so the banner, the config block, /api/health and the
    # browser URL all name the port that is actually bound rather than the 0
    # that was asked for.
    listen_port = resolve_listen_port(resolved.port, bind)
    allow_remote = resolved.allow_remote
    cors = resolved.cors
    token = resolved.token

    # Every warning in this block goes to stderr, so a deployment that
    # captures stdout for the banner (tools/smoke.py, the harness) still
    # sees the half of the configuration that will not work.
    refusal = _remote_bind_gate(bind, allow_remote, token)
    if refusal is not None:
        # serve has no --json flag of its own, so a global `-o json` is the
        # intent (read from argv; the callback has set _output_choice, but
        # serve never consults it). Refusing in that mode with prose beside
        # a JSON request breaks the one-error-object contract the config
        # preflight already keeps for the same refusal.
        _fail(refusal, refusal, 1, _json_on(False) or _argv_requests_json())
    # Resolve the coverage source before anything prints: a bad one is a
    # preflight refusal, and the token line below (stdout), the warnings
    # (stderr) and the "Starting" log line must not precede it. In JSON
    # mode the refusal is the one stderr object; in text mode the operator
    # is not told auth is enabled for a server that never starts.
    coverage = coverage_source_or_exit(json_output=_json_on(False) or _argv_requests_json())
    is_remote = bind not in LOOPBACK_HOSTS
    if is_remote:
        _secho(
            "warning: serving authenticated binary data on the network; "
            "restrict access at the firewall.",
            fg=typer.colors.YELLOW,
            err=True,
        )
    for warning in _cors_warnings(cors, resolved.cors_origins_requested):
        _secho(warning, fg=typer.colors.YELLOW, err=True)
    for warning in _ack_warnings(bind, allow_remote):
        _secho(warning, fg=typer.colors.YELLOW, err=True)
    for warning in _snapshot_warnings(resolved.snapshots):
        _secho(warning, fg=typer.colors.YELLOW, err=True)
    # IPv6 hosts need brackets in any URL spelling (a bare "::1" leaves
    # urlsplit with no hostname and a ".port" that raises).
    display_host = f"[{bind}]" if ":" in bind else bind

    _configure_logging(resolved.log_level)

    if token:
        _secho(
            f"token auth enabled: requests need Authorization: Bearer <token> "
            f"(SPA: open as http://{display_host}:{listen_port}/?token=<token>)",
            fg=typer.colors.GREEN,
        )
    # Loopback binds validate the Host header (DNS-rebinding guard); remote
    # binds (user opted in via --allow-remote) skip validation.
    #
    # The INSTALLED allowlist, never the `--cors-origin` flag it was resolved
    # from: the flag is the operator's spelling, `resolved.cors_origins` is what
    # `_allowed_origins` validated and normalized, and a request's Origin is
    # normalized again before it is matched. Installing the raw list is the
    # dropped-entry failure `_is_browser_origin` exists to prevent, and a
    # spelling the operator never wrote is the one the matcher then refuses. The
    # flag is also None whenever the origins came from RECOVERAGE_CORS_ORIGIN,
    # which installed an empty allowlist over the list the banner and
    # `recoverage config` render. `recoverage config` reads the resolved list,
    # so the preflight and the process answer the same question.
    _server.configure_security(
        cors_enabled=cors,
        cors_allowed_origins=resolved.cors_origins,
        auth_token=token or "",
        allowed_hosts=None if is_remote else set(LOOPBACK_HOSTS),
    )

    root = _project_dir()
    assets = assets_dir()
    listen_url = f"http://{display_host}:{listen_port}"
    # The browser opens against the interface the listener actually holds
    # (dashboard_url): --bind ::1 listens on IPv6 loopback only, so the
    # hard-coded http://127.0.0.1 (IPv4) would open a tab that refuses to
    # connect, and a wildcard bind answers on loopback while a named LAN
    # interface does not.
    url = dashboard_url(bind, listen_port)

    if regen:
        _serve_regen(root)

    _log.info("Starting recoverage server on %s (port=%d, cors=%s)", listen_url, listen_port, cors)

    # The full active configuration, resolved from flags and the environment,
    # so an operator can confirm what the process is actually running with.
    # Rendered ONCE and published to /api/health: the banner and the running
    # process's answer are the same values, so they cannot drift.  The token is
    # reported as set/unset, never by value.
    active = resolved._replace(port=listen_port, bind=bind, allow_remote=allow_remote).render()
    _server.configure_startup(active)
    # Install the transport bounds the same values report, before the listener
    # binds: a cap validated and then not installed is a config the banner
    # lies about.
    configure_transport(
        max_connections=resolved.max_connections,
        client_timeout_seconds=resolved.client_timeout,
    )
    # The coverage source was resolved in preflight above, so a bad one
    # still fails before the bind; the banner itself waits for the
    # listener (devserver.on_listening).
    on_listening(
        lambda: _echo_banner(
            url=url,
            listen_url=listen_url,
            assets=assets,
            coverage=coverage,
            active=active,
            cors=cors,
        )
    )

    browser_timer: clock.Timer | None = None
    # Set in every serve exit path beside the timer cancel: the probe an
    # already-running opener is parked in reads it each poll, so a serve
    # that died mid-probe cannot open a tab for a successor's listener.
    browser_cancelled = threading.Event()
    # Once-only latch for this serve's deferred tab: a duplicate execution
    # of the timer callback converges to one launch (see
    # _open_when_listening).  Per-serve, never process-global, so a second
    # serve() in one process still opens its own tab.
    browser_opened = _OnceLatch()
    # Armed under a guard the serve try below cannot provide: the try opens
    # only after _stop_on_sigterm, so a failure there (a serve run off the
    # main thread, where signal.signal refuses) escaped with this timer
    # still armed. It then fired into whatever later bound the port in this
    # process — the opener's listener probe cannot tell a successor's
    # listener from this serve's. Every failure path out of the arming
    # cancels, and the serve finally cancels again (a no-op once fired).
    try:
        if not no_open:
            # Daemon + kept reference: a hung opener must never delay interpreter
            # exit.  The finally below cancels the timer, and the opener asks the
            # listener before it launches, so a start that never got as far as
            # accepting does not pop a browser tab pointing at a dead port by
            # either route.  The timer parks on clock.sleep, the seam every other
            # wait in this module uses, so a patched clock fires it in simulation.
            browser_timer = clock.Timer(
                _BROWSER_OPEN_DELAY_SECONDS,
                _open_when_listening,
                args=(url, browser_cancelled, browser_opened),
            )
            browser_timer.start()
        restore_stop_handler = _stop_on_sigterm()
    except BaseException:
        browser_cancelled.set()
        if browser_timer is not None:
            browser_timer.cancel()
        raise

    # Start the watcher thread before the listener accepts. It parks until the
    # first /api/events client: an empty client set does not wait on the poll
    # interval, and the handler wakes it on that first subscription.
    from recoverage import api as _api_module

    ensure_db_watcher = _api_module._ensure_db_watcher
    stop_db_watcher = _api_module._stop_db_watcher

    # Warm the SPA shell cache off the request path: the first page load
    # would otherwise pay the asset read + minify + three full-strength
    # compressions synchronously.  Daemon thread, started before the listener
    # accepts; failures are logged and stay lazy.
    from recoverage.ui import warm_index_cache

    # Both starts are INSIDE the try, and the try opens at the first of them
    # rather than at bottle_app.run: each is a Thread.start, which raises
    # RuntimeError under thread exhaustion, and a raise there escaped before
    # the finally existed — so the armed opener popped a tab at a port nothing
    # was listening on half a second later, which is the exact outcome the
    # finally's own comment claims to cover.  A startup step that fails this
    # way is a failed start, whichever step it was.
    # restore_stop_handler is bound by the arming guard above, before the
    # try, so the finally below always finds the callable bound: signal.signal
    # only raises off the main thread, and a serve() run from a test thread
    # must fail the way it did before rather than through a NameError in the
    # cleanup.
    # Bound before the try for the reason the restore callable is: a start
    # that fails in ensure_db_watcher never creates the thread, and the
    # finally must not join a name that was never bound. Joining in the
    # finally, rather than abandoning the daemon, is what stops the warmup
    # outliving this serve() in a process that calls it again (a test runner,
    # an embedding caller): an un-joined warmup keeps compressing a shell
    # under INDEX_LOCK while the next serve's first request waits on that
    # lock, and on interpreter exit it is killed mid-build with its
    # publication half-done.
    warmup: threading.Thread | None = None
    warmup_started = False
    try:
        ensure_db_watcher()

        warmup = threading.Thread(
            target=warm_index_cache, name="recoverage-index-warmup", daemon=True
        )
        # Mark started only once start() returns: a Thread.start failure
        # (thread exhaustion) leaves the object unstarted, and joining an
        # unstarted thread raises RuntimeError inside the finally, masking
        # the startup failure that closed the try.
        warmup_started = False
        warmup.start()
        warmup_started = True

        bottle_app.run(
            host=bind,
            port=listen_port,
            quiet=True,
            server="wsgiref",
            server_class=_server_class_for(bind),
            handler_class=_KeepAliveRequestHandler,
        )
    except KeyboardInterrupt:
        # Ctrl+C is the documented way to stop the dashboard; wsgiref's
        # accept loop unwinds with KeyboardInterrupt — exit quietly instead
        # of dumping a traceback.  The deferred opener is cancelled by the
        # finally below, like every other way out of this block: a Ctrl+C
        # inside the 0.5s scheduling window is a failed start and must not pop
        # a tab at a dead port. Deferring here, not only in the finally,
        # covers the log line below: a second stop delivered to an
        # unblocked sibling thread trips the arm on this thread mid-line
        # (see _defer_signals), and that raise would escape the except arm
        # and skip the rest of the cleanup tail.
        _defer_signals()
        _log.debug("serve stopped on Ctrl+C")
    except OSError as e:
        # EADDRINUSE is the most common failure for a dashboard tool — a
        # second instance or another dev server on the same port.
        _fail(
            f"Failed to start server on {listen_url}: {e.strerror or e} "
            "(is another instance already running?)",
            f"failed to start server on {listen_url}: {e.strerror or e}",
            1,
            _json_on(False) or _argv_requests_json(),
            hint="is another instance already running?",
        )
    finally:
        # Once bottle_app.run has returned there is no listener left, so the
        # deferred opener has nothing to open: a start that failed (EADDRINUSE,
        # Ctrl+C, a thread that would not start) and one that ran and stopped
        # both pop a browser tab at a dead port if the timer is still armed.
        # One place covers every exit, including the unexpected one — an
        # OverflowError out of socket.bind() or a RuntimeError from a server
        # with no app installed used to leave the timer to fire half a second
        # after the traceback, which is the one exit path nobody had covered.
        # Cancel alone cannot be the whole answer: it returns before the timer
        # thread has stopped, so a callback already past its own check runs
        # anyway — hence the listener probe inside the opener.
        # A second stop signal landing inside restore_stop_handler (still
        # installed while its loop runs) raised KeyboardInterrupt out of the
        # restore and aborted this finally before the steps below ran: the
        # watcher kept polling, the browser timer stayed armed for a dead
        # port's successor, and the warmup thread was never joined. Defer
        # delivery across the restore so this cleanup always completes; a
        # stop that arrives here is already being honoured by this exit, and
        # the deferred signal is discarded by the restore below rather than
        # re-raised into a serve that is already leaving.
        # Blocked for the whole tail, not just the restore: unblocking after
        # the restore would deliver a pending stop at the restored
        # disposition in the middle of this cleanup (the default disposition
        # kills the process where it stands, the exact abrupt stop the arm
        # exists to prevent), and leaving the arm installed across the tail
        # would raise out of it the same way. Blocked here, the pending
        # signal is delivered only once serve has returned to its caller.
        _defer_signals()
        try:
            # The watcher this run started is this run's to stop: left running, it
            # outlives serve() in the process that called it and keeps polling.
            stop_db_watcher()
            # A start that never reached the bind leaves the banner armed; it must
            # not fire for a listener some later caller in this process builds.
            on_listening(None)
            browser_cancelled.set()
            if browser_timer is not None:
                browser_timer.cancel()
            if warmup is not None and warmup_started:
                # No timeout: the build is bounded work (one shell, three
                # compressions), and an unbounded join here is the honest price
                # of not leaving it running under the next serve. A join that
                # timed out and fell through would re-open exactly the leak this
                # closes while reading as if it were closed.  Routed through
                # the clock seam's unbounded arm so the one remaining bare
                # join reads as a deliberate no-deadline join (``inf``) on the
                # same seam every bounded join uses, not a bypass of it.
                clock.join_thread(warmup, math.inf)
            # Restore last, after the joins above. The arm
            # stays installed (deferred, see _defer_signals) while the tail
            # runs, so a stop tripped by delivery to a sibling thread is
            # consumed by the arm's stand-down at a bytecode boundary here,
            # before the restore's signal.signal install below. Restoring
            # first opened the install to that same delivery: CPython marks
            # the handler slot empty for the duration of the install, and a
            # delivery landing in that window is reported as an ignored
            # OSError from inside the signal machinery. Joining first also
            # drains the GIL competitors that widened that window.
            restore_stop_handler()
        finally:
            _resume_signals()


def _export_write_failed(
    exc: OSError | UnicodeError, output_format: str, progress: str, json_output: bool = False
) -> NoReturn:
    """Report a failed write on the export's stdout and exit 1.

    ONE tail for every ``--format`` arm, so a half-written redirect reads the
    same whichever format produced it: ENOSPC, a quota, a closed pipe on a
    network mount. Without it the failure escapes as an OSError traceback from
    whichever arm happened to lack the guard, and the operator is left with a
    truncated file and a stack trace instead of the operation that failed.

    *progress* names how far the arm got ("after 12 of 40 section rows", or
    "while writing the document" for the single-write JSON arm), because the
    file the operator is looking at is the one this ran out of room on.

    ``UnicodeError`` joins ``OSError`` for the same reason: a stream that could
    not be pinned (a pipe wrapper, a closed stream, a test double without
    ``reconfigure``) still holds its own error handler, and a target id the
    filesystem spelled with a byte outside UTF-8 reaches the writer as a lone
    surrogate that strict encoding refuses.  That is a truncation like any
    other, so it reads as one instead of escaping as a traceback.
    """
    _fail(
        f"Error: {output_format} export failed {progress} "
        f"({type(exc).__name__}: {exc}). The output is truncated; free space "
        "or redirect to another path and retry.",
        f"{output_format} export failed {progress} "
        f"({type(exc).__name__}: {exc}). The output is truncated",
        1,
        json_output,
        hint="free space or redirect to another path and retry",
    )


@app.command()
def stats(
    target: str | None = typer.Option(
        None, "--target", "-t", metavar="TARGET", help="Target ID (default: all)"
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    no_color: bool = _no_color_option(),
) -> None:
    """Print coverage stats as a table (or JSON with --json).

    Exits 1 when the coverage source holds no document, or when --target
    names a target no build has written. Text mode writes that error to
    stderr. JSON mode writes one stderr line, ``{"error":{"kind","message","hint"}}``.
    A JSON success is ``{"items","total"}``.
    """
    _use_utf8_stdout()
    json_output = _json_on(json_output)

    from rich import box
    from rich.console import Console
    from rich.markup import escape
    from rich.table import Table

    from recoverage.reporting import pct_1dp

    with _open_targets(target, json_output=json_output) as (snapshots, targets):
        if json_output:
            typer.echo(_dumps([_get_stats(snapshots, tid, json_output=True) for tid in targets]))
            return

        # Rich detects NO_COLOR and TERM=dumb on its own, but not the
        # --no-color flag (a process-wide setting it cannot see), so the
        # resolved opt-out is passed through: a table is the widest colored
        # surface the CLI has, and it must honor the same three opt-outs
        # every _secho caller does.
        console = Console(
            no_color=True if _color_off() else None, highlight=False, theme=Theme(RICH_STYLES)
        )
        for index, tid in enumerate(targets):
            data = _get_stats(snapshots, tid)
            # Blank line between targets, never before the first one: the
            # same rule `export --format md` follows, so redirected output
            # does not start with an empty line.
            if index:
                console.print()
            # escape(): the target id is a value out of a coverage document,
            # and Rich reads square brackets in a printed string or a table
            # cell as markup. The CSV and Markdown arms route the same value
            # through reporting.csv_safe / reporting.md_safe for the same
            # reason.
            console.print(f"[bold cyan]{escape(metrics.terminal_safe(tid))}[/bold cyan]")

            if data["summary"]:
                s = data["summary"]
                total_fn = s.get("totalFunctions", 0)
                matched_fn = s.get("matchedFunctions", 0)
                # Floored, like every other match figure rebrew reports: 2809
                # of 2810 functions is 99.96%, and round() printed that line as
                # "(100.0%)" with a function still unmatched beside it.
                pct = floor_pct(matched_fn, total_fn, 1)
                console.print(f"  Functions: {matched_fn:,} of {total_fn:,} matched ({pct}%)")

            # box.SIMPLE_HEAD, not Rich's stock HEAVY_HEAD: the rest of this
            # product draws a hairline and square corners (--radius-hair, the
            # Potato tables' bordercolor), and a heavy double rule around eight
            # right-aligned numbers is the library's demo look, not a readout.
            # One rule under the header is all a table of figures needs to be
            # read down a column.
            table = Table(show_header=True, header_style="bold", box=box.SIMPLE_HEAD)
            table.add_column("Section", style="cyan")
            table.add_column("Size", justify="right")
            table.add_column("Cells", justify="right")
            # STUB is dim, not red: it is a stand-in, the dashboard paints it
            # grey, and red is kept for failure there and in `check`.
            table.add_column("EXACT", justify="right", style="green")
            table.add_column("RELOC", justify="right", style="blue")
            table.add_column("NEAR", justify="right", style="yellow")
            table.add_column("STUB", justify="right", style="dim")
            table.add_column("Coverage", justify="right", style="bold")

            for sec_name, sec in data["sections"].items():
                size, cells, exact, reloc, near_match, stub, coverage_pct = section_row(sec)
                table.add_row(
                    escape(metrics.terminal_safe(sec_name)),
                    f"{size:,} B",
                    f"{cells:,}",
                    f"{exact:,}",
                    f"{reloc:,}",
                    f"{near_match:,}",
                    f"{stub:,}",
                    f"{pct_1dp(coverage_pct):.1f}%",
                )

            console.print(table)


@app.command()
def export(
    output_format: ExportFormat = typer.Option(
        ExportFormat.json,
        "--format",
        help="Output format (choose json, csv, or md)",
    ),
    json_flag: bool = typer.Option(
        False, "--json", help="Output JSON (shorthand for --format json)"
    ),
    target: str | None = typer.Option(
        None, "--target", "-t", metavar="TARGET", help="Target ID (default: all)"
    ),
    no_color: bool = _no_color_option(),
) -> None:
    """Export coverage data to stdout.

    JSON verbatim. CSV cells that start with a spreadsheet formula or
    control character are prefixed with an apostrophe, rows end in a line
    feed on every platform, and a line break inside a cell is written as the
    document spells it. Markdown cells escape backslashes and pipes and fold
    line breaks.

    The rows are the only thing on stdout, so a redirect or a pipe gets
    clean data. Exits 1 when the coverage source holds no document or
    --target names a target no build has written, and the report goes to
    stderr (as one JSON error object under --format json).

    --json is the spelling every other reporting command takes (stats,
    check, config), and it means --format json. Naming both, with a --format
    that is not json, is a usage error rather than a silent winner. The
    group ``-o``/``--json`` must agree the same way: ``-o json`` with
    ``--format csv`` names two formats and is refused, and ``-o text``
    suppresses ``--format json``'s envelope (the rows stay JSON, the
    refusal reads as text). ``-o`` never overrides ``--format`` itself.
    """
    _use_utf8_stdout()
    # The group choice is read once, before --format rewrites anything:
    # _json_on folds it with the local flag, so a global -o json beside
    # --format csv would otherwise emit a JSON envelope over a CSV
    # stream, and -o text beside --format json a prose refusal over a
    # JSON rows contract. Both are two formats named for one stdout.
    global_json = _output_choice.get() == "json"
    global_text = _output_choice.get() == "text"
    if json_flag and output_format is not ExportFormat.json:
        _fail(
            f"Error: --json and --format {output_format.value} cannot be "
            "combined: --json is shorthand for --format json.",
            f"--json and --format {output_format.value} cannot be combined",
            2,
            True,
        )
    if global_json and output_format is not ExportFormat.json:
        _fail(
            f"Error: -o json and --format {output_format.value} cannot be "
            "combined: -o json is shorthand for --format json.",
            f"-o json and --format {output_format.value} cannot be combined",
            2,
            True,
        )
    if json_flag:
        output_format = ExportFormat.json
    # -o text wins over --format json for the envelope only: the rows
    # stay JSON (the format the caller named), the refusal reads text.
    json_output = output_format is ExportFormat.json and not global_text

    with _open_targets(target, json_output=json_output) as (snapshots, targets):
        all_data = [_get_stats(snapshots, tid, json_output=json_output) for tid in targets]

    if output_format == ExportFormat.json:
        # BrokenPipeError falls through to main(), which owns the
        # `export | head` contract (devnull, then exit 1); only the other
        # write errors are reported here.
        try:
            typer.echo(_dumps(all_data))
        except (OSError, UnicodeError) as exc:
            if isinstance(exc, BrokenPipeError):
                raise
            _export_write_failed(exc, "JSON", "while writing the document", json_output=True)

    elif output_format == ExportFormat.csv:
        import csv

        # The csv module owns every line break it writes: stdout's newline
        # translation is switched off and the rows end in a bare "\n", so a row
        # ends in exactly one line break on every platform (see
        # reporting.csv_text).  Left on, Windows' text-mode stdout also
        # rewrote a "\n" INSIDE a quoted cell (a section or target name can
        # hold one) to "\r\n", and the cell read back was not the name the
        # document holds.
        stream = _utf8_stream(sys.stdout)
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(newline="")
        written = 0
        total = sum(len(data["sections"]) for data in all_data)
        try:
            writer = csv.writer(stream, lineterminator="\n")
            writer.writerow(CSV_HEADER)
            for data in all_data:
                for sec_name, sec in data["sections"].items():
                    writer.writerow(csv_row(data["target"], sec_name, sec))
                    written += 1
            stream.flush()
        except (OSError, UnicodeError) as exc:
            # BrokenPipeError reaches main(), which repoints stdout at
            # devnull and reports the truncation with exit 1; swallowing it
            # here would export a complete file and exit 0.
            if isinstance(exc, BrokenPipeError):
                raise
            _export_write_failed(
                exc, "CSV", f"after {written} of {total} section rows", json_output=json_output
            )
        finally:
            # Detach on EVERY path, not only the successful one: the wrapper
            # _utf8_stream built owns sys.stdout's buffer, and its destructor
            # closes what it wraps. Leaving it attached to unwind out of a
            # failed write closed the real stdout, so the error the operator
            # needed was replaced by a ValueError from the interpreter's
            # final flush. detach() flushes, so a pending write can make it
            # raise the same OSError; the exit is already reported and a
            # second one here would mask it.
            if isinstance(stream, io.TextIOWrapper) and stream is not sys.stdout:
                with contextlib.suppress(OSError, ValueError):
                    stream.detach()

    elif output_format == ExportFormat.md:
        written = 0
        total = sum(len(data["sections"]) for data in all_data)
        try:
            # One write per target, not per line: typer.echo resolves
            # stdout and strips colour on every call, so the per-line
            # spelling paid that per row. markdown_text([data]) is
            # exactly the lines above each followed by a newline, so
            # the bytes are unchanged and a failed write still counts
            # only the targets fully written. The blank separator line
            # between targets is written explicitly: a one-item list
            # never emits the separator markdown_lines places between
            # items, so without it multi-target tables ran together.
            # Row accounting stays per target, credited once that
            # target's table has been written.
            for index, data in enumerate(all_data):
                prefix = "\n" if index else ""
                typer.echo(prefix + markdown_text([data]), nl=False)
                written += len(data["sections"])
        except (OSError, UnicodeError) as exc:
            # BrokenPipeError reaches main(); see the CSV arm above.
            if isinstance(exc, BrokenPipeError):
                raise
            _export_write_failed(
                exc,
                "Markdown",
                f"after {written} of {total} section rows",
                json_output=json_output,
            )


def _decimal_parts_to_float(whole: str, frac: str) -> float:
    """The correctly rounded float *whole*``.``*frac* spells, built digit-wise.

    Neither run is materialized as one int: ``int(frac)`` on a run past
    ``sys.get_int_max_str_digits()`` (4300) raises ``ValueError``, so a
    fraction of 5000 digits read as "not a number" rather than the value
    it spells, and ``10 ** len(frac)`` builds a multi-kilobit int only to
    divide it back down.  And ``float(parse_ascii_int(whole)) + head / 10**n``
    double-rounds: ``3.62436`` came back ``3.6243600000000002`` beside the
    correctly rounded ``float("3.62436")``, and a tail past the 17
    significant digits was neither validated nor correctly rounded (its
    sticky step was one ULP of the fraction alone, far below the ULP of
    the sum).  So the digits are handed to ``float()`` as a string --
    CPython's parser is correctly rounded at any length -- but bounded:
    only the significant digits that can move the result are kept (the
    leading 800, far past the ~767 digits that decide a double's
    rounding, plus a sticky marker so a dropped nonzero tail still
    rounds up), the whole part is capped the same way, and a long run of
    leading fraction zeros becomes an exponent instead of 800 literal
    zeros.  Callers range-check on the digit runs themselves, so this
    helper only has to spell the float, never decide admission.
    """
    # Validate every digit: a caller that partitioned on "." accepted any
    # tail, and digits past the kept head were never read at all, so
    # "0.12345678901234567x" parsed as a number.  ``parse_ascii_int`` on the
    # whole run would materialize the int this helper avoids, so the
    # alphabet is checked directly (the callers' oracle requires it).
    if not whole.isascii() or not whole.isdigit():
        raise ValueError(f"not an ASCII base-10 integer: {whole!r}")
    if frac and (not frac.isascii() or not frac.isdigit()):
        raise ValueError(f"not an ASCII base-10 integer: {frac!r}")
    stripped_whole = whole.lstrip("0") or "0"
    # A whole part far past the float range overflows ``float()`` here; the
    # callers catch that as the usage error it is.  Capping the kept digits
    # keeps a 5000-digit run from handing ``float()`` a string it must scan
    # in full only to overflow.
    if len(stripped_whole) > 400:
        raise OverflowError("integer too large to convert to float")
    if not frac:
        return float(stripped_whole)
    stripped = frac.lstrip("0")
    if not stripped:
        return float(stripped_whole)
    leading_zeros = len(frac) - len(stripped)
    head = stripped[:800]
    sticky = any(digit != "0" for digit in stripped[800:])
    # ``float`` of the joined spelling rounds once, correctly.  The kept
    # head carries enough digits that the dropped tail can only move the
    # exact value by far less than half a ULP of the head's rounding, so
    # appending a trailing "1" (the sticky bit, one unit in the last kept
    # place) reproduces the correctly rounded result without materializing
    # either recombined int.
    tail = "1" if sticky else ""
    # Spelled as a plain decimal: the whole part, a point, the dropped
    # leading zeros, then the kept significant digits.  ``float()`` rounds
    # that spelling once, correctly, where the old digit-wise sum rounded
    # twice.  The dropped zeros are capped at 400 -- past that the value
    # is below 1e-400, underflows to 0.0, and the nearest float is 0.0
    # either way -- so a 5000-zero run never reaches the parser whole.
    zeros = "0" * min(leading_zeros, 400)
    return float(f"{stripped_whole}.{zeros}{head}{tail}")


def _checked_max_age_hours(value: str, json_output: bool) -> float:
    """*value* as a backup overdue bound in hours, or exit 2 through ``_fail``.

    The flag is text for the same reason ``--min-coverage`` is: click's
    ``FLOAT`` runs the value through ``float()``, which accepts ``inf``,
    ``nan``, Unicode digits and the ``_`` separator. ``inf``/``nan`` are not
    merely odd spellings here — neither compares greater than an age, so a
    monitor handed either reads a stale backup as fresh and exits 0
    forever, the one failure ``check-backup`` exists to catch. ``1_0``
    would be read as 10h rather than refused. Only ASCII digits and one
    ASCII dot survive, and the bound must be finite and non-negative.
    The trim is ASCII-only (``config.strip_ascii_whitespace``), like
    every numeric spelling here.
    """
    text = config.strip_ascii_whitespace(value)
    whole, _dot, frac = text.partition(".")
    parsed: float | None = None
    # A bare-dot spelling (``.5``, ``5.``) is a number to every other
    # reader of this flag -- ``float(".5") == 0.5``, and the fuzz oracle
    # accepts both -- so refusing one while ``--min-coverage`` accepts the
    # same spelling made the two bounds disagree on what a number is.
    # Accept a missing whole part as 0 and a missing fraction as ``""``;
    # ``_decimal_parts_to_float`` rejects an empty whole part, so hand it
    # ``"0"`` here instead.
    if (whole or frac) and "." not in frac:
        try:
            parsed = _decimal_parts_to_float(whole or "0", frac)
        except ValueError:
            parsed = None
        except OverflowError:
            # A digit run wide enough to overflow ``float()``: the value is
            # not a bound anyone can schedule against, so refuse it here
            # rather than returning an infinity the caller would compare
            # against silently.
            _fail(
                f"Error: --max-age-hours is not a valid bound: {value!r}.",
                "--max-age-hours is not a valid bound",
                2,
                json_output,
            )
    # An absurdly long digit run overflows ``float()`` to ``inf`` instead of
    # being refused by the parse, so finiteness is a separate guard: the
    # bound is a comparison, and a non-finite one can never be a "past this
    # age" monitor.
    if parsed is None or parsed < 0 or not math.isfinite(parsed):
        _fail(
            f"Error: --max-age-hours is not a valid bound: {value!r}.",
            "--max-age-hours is not a valid bound",
            2,
            json_output,
        )
    return parsed


def _checked_min_coverage(value: str, json_output: bool) -> float:
    """*value* as a coverage percentage, or exit 2 through ``_fail``.

    The flag is text for the same reason ``--port`` is: click's ``FLOAT`` runs
    the value through ``float()``, which accepts ``inf``, ``nan``, Unicode
    digits and the ``_`` separator, so a CI gate could be handed a threshold
    that is not the number that was typed.  A leading sign is allowed and a
    number outside 0..100 is a usage error the range check reports (the
    docstring's "between 0 and 100" arm), not a parse error; everything
    after it must be ASCII digits and one ASCII dot.  The trim is
    ASCII-only (``config.strip_ascii_whitespace``), like every numeric
    spelling here.
    """
    text = config.strip_ascii_whitespace(value)
    sign = ""
    if text[:1] in ("+", "-"):
        sign, text = text[0], text[1:]
    whole, _dot, frac = text.partition(".")
    parsed: float | None = None
    # The bare-dot spellings (``.5``, ``5.``) are numbers here too, as
    # ``_checked_max_age_hours`` now reads them: an empty whole part is 0
    # and an empty fraction contributes nothing, so the range check below
    # runs on the same digit runs ``float()`` would read.
    if (whole or frac) and "." not in frac:
        try:
            # Build the value from integers rather than ``float("...")`` on
            # the joined string: the string form round-trips through a
            # binary float, so 0.00000000000000000000000000001 (5e-29) read
            # back as 0.1 -- a gate of ~0% that passes everything -- and a
            # 40-digit whole part overflowed to 1e40 instead of missing the
            # 0..100 range check as a clean usage error.
            whole_int = parse_ascii_int(whole or "0")
            frac_nonzero = any(digit != "0" for digit in frac)
            # Range-check on the digit runs before converting to float:
            # ``100.0000000000000000001`` (>100, a usage error) rounds to
            # exactly ``100.0`` in binary floating point, so a float-only
            # check admitted it as a 100% gate; likewise a negative sign on
            # any non-zero fraction is < 0 however small.  Compare the
            # exact decimal ``whole.frac`` against 0..100 first.
            if sign == "-" and (whole_int or frac_nonzero):
                _fail(
                    f"Error: --min-coverage must be between 0 and 100, got {value!r}.",
                    "--min-coverage must be between 0 and 100",
                    2,
                    json_output,
                )
            if whole_int > 100 or (whole_int == 100 and frac_nonzero):
                _fail(
                    f"Error: --min-coverage must be between 0 and 100, got {value!r}.",
                    "--min-coverage must be between 0 and 100",
                    2,
                    json_output,
                )
            parsed = _decimal_parts_to_float(whole or "0", frac)
            if sign == "-":
                parsed = -parsed
        except ValueError, OverflowError:
            parsed = None
    if parsed is None:
        _fail(
            f"Error: --min-coverage is not a number: {value!r}.",
            "--min-coverage is not a number",
            2,
            json_output,
        )
    if not (0.0 <= parsed <= 100.0):
        _fail(
            f"Error: --min-coverage must be between 0 and 100, got {parsed!r}.",
            "--min-coverage must be between 0 and 100",
            2,
            json_output,
        )
    return parsed


def _exact_min_coverage(value: str, json_output: bool) -> Decimal:
    """The typed threshold as an exact ``Decimal``, refusing excess precision.

    ``_checked_min_coverage`` validates the spelling and range and returns
    a float, but a threshold typed with more significant digits than a
    double holds is rounded on the way in: ``57.500000000000000001`` became
    ``57.5``, so a section at exactly 57.5% passed a gate the operator set
    above it, and ``99.99999999999999999`` became ``100.0``, failing a
    section that meets the typed bound.  ``reporting.gate`` compares an
    exact ``Decimal`` threshold against the exact byte ratio, so the
    decision never has to go through a binary float.

    Past 40 significant digits the gate refuses (exit 2) rather than
    deciding on the rounded float: ``57.5`` + 40 zeros + ``1`` collapsing
    to ``57.5`` passes a section at exactly 57.5% that the typed bound
    fails.  A deciding value that is not the typed value decides nothing.

    Trailing fractional zeros carry no significance: ``50.000...0``
    (a hundred zeros) is exactly ``50``, so they are trimmed before
    the count and before the ``Decimal`` is built.  Counting them
    refused an exactly representable threshold a fixed-point writer
    spells with a long fraction, and building the ``Decimal`` from
    the untrimmed spelling kept a 5000-digit exponent the rational
    comparison would have to carry.

    The trim is ASCII-only (``config.strip_ascii_whitespace``), like
    every numeric spelling here: ``str.strip()`` also removed Unicode
    spaces, so a value padded with a non-breaking space parsed while
    ``--port`` refused the same padding.
    """
    text = config.strip_ascii_whitespace(value)
    if text[:1] in ("+", "-"):
        text = text[1:]
    whole, _, frac = text.partition(".")
    frac = frac.rstrip("0")
    significant = (whole + frac).lstrip("0")
    if len(significant) > 40:
        _fail(
            "Error: --min-coverage carries more than 40 significant digits; "
            "refusing to decide on a rounded threshold.",
            "--min-coverage carries more than 40 significant digits",
            2,
            json_output,
        )
    # The caller has already validated the grammar and the 0..100 range,
    # so the stripped text is a plain ASCII decimal ``Decimal`` reads
    # exactly; a sign can only precede zero here, which reads the same.
    # Rebuilt from the trimmed parts: leading fractional zeros stay
    # (they are positional), trailing ones are gone above.
    if not whole and not frac:
        # No digits were typed ("" / "." / a bare sign): deciding on a
        # fallback float would judge the gate on a value the operator
        # never wrote.  The caller validated the grammar, so this is
        # unreachable through ``check``; refuse rather than let a future
        # caller decide on one.
        _fail(
            f"Error: --min-coverage is not a number: {config.strip_ascii_whitespace(value)!r}.",
            "--min-coverage is not a number",
            2,
            json_output,
        )
    return Decimal(f"{whole}.{frac}" if frac else whole or "0")


@app.command()
def check(
    min_coverage: str = typer.Option(
        ...,
        "--min-coverage",
        "-m",
        metavar="PERCENT",
        help="Minimum coverage percentage (0-100)",
    ),
    target: str | None = typer.Option(
        None, "--target", "-t", metavar="TARGET", help="Target ID (default: all)"
    ),
    section: str | None = typer.Option(
        None, "--section", "-s", metavar="SECTION", help="Section name (default: all)"
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    no_color: bool = _no_color_option(),
) -> None:
    """Check coverage against a threshold (CI gate).

    Exits 0 when every compared section meets the threshold, 1 when one does
    not or when nothing could be compared (no sections matched, or no tracked
    sections), and 2 for a bad --min-coverage or an unreadable coverage
    document. On exit 1 the verdict document is on stdout, with the
    nothing-compared reason on stderr. A section the grid never records
    matches for is reported SKIP, unless --section named it, which FAILs.
    """
    _use_utf8_stdout()
    json_output = _json_on(json_output)
    # _checked_min_coverage already refuses a value outside 0..100 as a
    # usage error; the range check lives there so the parser and the
    # check command cannot disagree about which message a bad gate gets.
    _checked_min_coverage(min_coverage, json_output)
    # The decision compares the typed digits exactly (see
    # ``_exact_min_coverage``), which refuses a run too long to carry
    # exactly rather than deciding on the float; the JSON document below
    # spells the deciding value through ``float``.
    exact_threshold = _exact_min_coverage(min_coverage, json_output)

    with _open_targets(target, missing_exit_code=2, json_output=json_output) as (
        snapshots,
        targets,
    ):
        stats = [(tid, _get_stats(snapshots, tid, json_output=json_output)) for tid in targets]

    outcome = gate(stats, min_coverage=exact_threshold, section=section)
    skipped = set(outcome.skipped_targets)
    by_target: dict[str, list[Verdict]] = {}
    for verdict in outcome.verdicts:
        by_target.setdefault(verdict.target, []).append(verdict)

    for tid, _ in stats:
        if tid in skipped:
            # A per-section verdict, so it belongs on stdout with the
            # PASS/FAIL lines: `check 2>/dev/null` must not drop the sections
            # it declined to gate.  Under --json the note is spelled
            # beside the document below (stderr, last line the error
            # envelope when the run fails), so it is not repeated here.
            if not json_output:
                # terminal_safe on the target id: it is a value out of a
                # coverage document, and _secho's LF exemption would let a
                # newline in it forge a second verdict line in the output
                # a CI reader scans for PASS -- the same spelling the
                # stats table applies to the same value.
                _secho(
                    f"SKIP: {metrics.terminal_safe(tid)} has no section {section}",
                    fg=typer.colors.YELLOW,
                )
            continue
        if json_output:
            continue
        for verdict in by_target.get(tid, ()):
            # terminal_safe on both document values: a target id or section
            # name carrying a newline would forge a second PASS/FAIL line
            # in the output a CI reader scans, beside the real verdict --
            # the stats table sanitizes the same values for the same reason.
            _secho(
                f"{verdict.status}: {metrics.terminal_safe(tid)} "
                f"{metrics.terminal_safe(verdict.section)} {verdict.human}",
                fg=_VERDICT_COLORS[verdict.status],
            )

    if json_output:
        # The document echoes the deciding threshold exact: ``_dumps``
        # spells the Decimal with its own digits, so the one JSON number
        # a reader gets is the value the verdict was compared against,
        # not the nearest double.
        document = outcome.document()
        # A target without the requested section is skipped above on
        # stderr; the JSON document is the machine channel, so the skip
        # belongs in it too -- otherwise a pass with one target never
        # gated reads identically to a pass over every target.
        document["skipped_targets"] = list(outcome.skipped_targets)
        # The per-target SKIPs spell the skipped sections on stderr.
        # stdout carries the one JSON document and nothing else, and
        # stderr's last line still comes from _fail when the run fails
        # (the reason covers the all-skipped case), so a reader who
        # empties stderr keeps the envelope and a reader who empties
        # stdout keeps the JSON.
        for tid in outcome.skipped_targets:
            _secho(
                f"SKIP: {metrics.terminal_safe(tid)} has no section {section}",
                fg=typer.colors.YELLOW,
                err=True,
            )
        typer.echo(_dumps(document))
    if outcome.reason is not None:
        _fail(
            f"Error: {outcome.reason}.",
            outcome.reason,
            1,
            json_output,
        )
    if not outcome.passed:
        raise typer.Exit(1)


@app.command()
def regen(
    no_color: bool = _no_color_option(),
    json_output: bool = typer.Option(
        False, "--json", help="Errors on stderr are a single JSON object"
    ),
) -> None:
    """Refresh the live project view without writing coverage files.

    Progress and errors go to stderr. Portable snapshots are read-only;
    unset RECOVERAGE_SNAPSHOTS to refresh a project. The run takes the
    cross-process regen lock (``.recoverage-regen.lock`` beside
    ``rebrew-project.toml``); the only file written is that lock file.
    Exits 1 when the refresh fails. With --json, a successful refresh writes
    {"status":"ok"} to stdout and errors use the stderr envelope.
    """
    from recoverage._paths import project_dir as _project_dir

    _use_utf8_stdout()
    _use_utf8_stderr()
    json_output = _json_on(json_output)
    _check_env_or_exit(json_output=json_output)
    _run_regen(_project_dir(), json_output=json_output)
    if json_output:
        typer.echo(_dumps({"status": "ok"}))
    else:
        _secho("Done: live coverage refreshed.", fg=typer.colors.GREEN, err=True)


@app.command()
def backup(
    to: str | None = typer.Option(
        None,
        "--to",
        metavar="PATH",
        help="Archive path, or a directory for the stamped default name (an existing "
        "one, or any path ending in /). "
        "Defaults to $RECOVERAGE_BACKUP_DIR, else a backups/ in the portable snapshot "
        "directory's parent (copy it off that tree; see docs/RECOVERY.md).",
    ),
    as_json: bool = typer.Option(
        False, "--json", help="Emit the verified archive description as a JSON object"
    ),
    no_color: bool = _no_color_option(),
) -> None:
    """Copy every coverage document into one archive, then read it back.

    Requires RECOVERAGE_SNAPSHOTS to select portable exports. Canonical project
    metadata and history belong to Rebrew and are never backed up or overwritten
    by this command. Preserve older exported history with coverage import-history
    before retiring its original snapshots.

    Every archive is verified before this command reports success: each
    member's bytes are read back and checked against the manifest, so a
    green exit means a restore could read it, not only that a write
    returned. An archive is written through a temp file and fsynced before
    its name is published, so a crash mid-run leaves the previous backup
    rather than a truncated one.

    Exits 1 when there is nothing to back up (an empty archive would verify
    and then restore to an empty dashboard), and prints the members and
    their digests either as a table or, with --json, as an object.
    """
    from rich import box
    from rich.console import Console
    from rich.markup import escape
    from rich.table import Table

    from recoverage.backup import BackupError, write_backup

    _use_utf8_stdout()
    _use_utf8_stderr()
    as_json = _json_on(as_json)
    _check_env_or_exit(json_output=as_json)
    if config.snapshot_override() is None:
        _fail(
            "Error: select portable exports with RECOVERAGE_SNAPSHOTS. "
            "Project metadata is managed by Rebrew.",
            "select portable exports with RECOVERAGE_SNAPSHOTS",
            2,
            as_json,
        )
    # ``config.path_setting_error`` is the shared blank/padded verdict, the
    # invisible edges included.  A present-but-blank ``--to`` is a
    # configuration error, not an absent one: ``to=""`` (an empty
    # unit-file/env expansion) would otherwise fall through to
    # ``RECOVERAGE_BACKUP_DIR`` or the default beside the coverage
    # directory, writing the archive somewhere the operator never named,
    # and ``to="   "`` named a file of spaces in the cwd.  Same refusal
    # the environment spelling gets from ``backup_dir_from_env``; a padded
    # ``--to`` names a directory with spaces (or a BOM) in it, where no
    # operator looks.  Trimming either would accept a spelling every
    # other path setting refuses trimmed (``_paths``' snapshots override,
    # ``backup_dir_from_env``).  An absent ``--to`` is the only spelling
    # that falls back.
    if to is not None and config.path_setting_error(to) == "empty":
        _fail(
            "Error: --to: set but empty (omit it, or give it a path)",
            "--to: set but empty",
            2,
            as_json,
        )
    if to is not None and config.path_setting_error(to) == "padded":
        _fail(
            "Error: --to: leading or trailing whitespace (omit it, or give it a path)",
            "--to: leading or trailing whitespace",
            2,
            as_json,
        )
    destination = _expanduser_path(to, as_json=as_json) if to is not None else None
    if to and destination is not None and to.endswith(_PATH_SEPARATORS):
        # "--to backups/" names a directory, but Path drops the separator, and
        # a path that did not exist yet became an archive FILE named "backups"
        # with no extension. Creating it first is what makes it read as one.
        try:
            destination.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            _fail(
                f"Error: cannot create {destination}: {exc}",
                f"cannot create {destination}: {exc}",
                1,
                as_json,
            )
    try:
        info = write_backup(coverage_source(), destination)
    except BackupError as exc:
        _fail(f"Error: {exc}", str(exc), 1, as_json)
    if as_json:
        typer.echo(_archive_json(info, left_out=True))
        return
    # The member name is a filename out of the portable snapshot directory and can
    # carry markup characters, so it goes through escape() like every other
    # value out of a document that reaches a Rich surface.
    table = Table(show_header=True, header_style="bold", box=box.SIMPLE_HEAD)
    table.add_column("Document", style="cyan")
    table.add_column("Bytes", justify="right")
    table.add_column("SHA-256")
    for name, size, digest in info.members:
        table.add_row(escape(metrics.terminal_safe(name)), f"{size:,}", digest[:16])
    Console(
        no_color=True if _color_off() else None, highlight=False, theme=Theme(RICH_STYLES)
    ).print(table)
    _secho(
        f"Verified backup: {info.path}, {_counted(len(info.members), 'document', 'documents')}, "
        f"{info.total_bytes:,} bytes, taken {info.created}.",
        fg=typer.colors.GREEN,
        err=True,
    )
    if info.left_out:
        from recoverage.metrics import log_safe as _log_safe

        # Document-derived text: a path can carry a line break.
        lines = [f"  {_log_safe(' '.join(row))}" for row in info.left_out]
        typer.echo("\n".join(["Left out (back these up with the project):", *lines]), err=True)


@app.command()
def restore(
    archive: str = typer.Argument(
        ..., metavar="ARCHIVE", help="Backup archive written by 'recoverage backup' (.tar)"
    ),
    force: bool = typer.Option(
        False,
        "--force",
        "-f",
        help="Restore over documents that differ from the archive's",
    ),
    as_json: bool = typer.Option(
        False, "--json", help="Emit the restored documents as a JSON object"
    ),
    no_color: bool = _no_color_option(),
) -> None:
    """Put a verified backup's documents back into the portable snapshot directory.

    The archive is verified in full before publication. Each file lands
    through an atomic replace, but the directory is not replaced in one step:
    stop readers during restore. Handled failures attempt rollback; incomplete
    rollback or a process crash can require manual recovery of retained originals.

    Refuses differing archived files or stale coverage documents unless --force
    is given. Rolling an old archive over a rebuilt tree discards later status
    transitions, and regen cannot recover what a rollback drops. Verified safe
    flat archive members can include original binaries as well as coverage
    documents. A corrupt archive, an unsafe member name and an unreadable file
    are refused even with --force.

    Requires RECOVERAGE_SNAPSHOTS. Offline readers detect restored files
    automatically; regen is a live-project operation and refuses offline mode.
    """
    from recoverage.backup import BackupError, restore_backup

    _use_utf8_stdout()
    _use_utf8_stderr()
    as_json = _json_on(as_json)
    _check_env_or_exit(json_output=as_json)
    if config.snapshot_override() is None:
        _fail(
            "Error: select portable exports with RECOVERAGE_SNAPSHOTS.",
            "select portable exports with RECOVERAGE_SNAPSHOTS",
            2,
            as_json,
        )
    try:
        written = restore_backup(
            _expanduser_path(archive, as_json=as_json), coverage_source(), force=force
        )
    except BackupError as exc:
        _fail(f"Error: {exc}", str(exc), 1, as_json)
    if as_json:
        typer.echo(
            _dumps(
                {
                    "restored": len(written),
                    "target": str(written[0].parent if written else coverage_source()),
                    "documents": [p.name for p in written],
                }
            )
        )
        return
    _secho(
        f"Restored {_counted(len(written), 'document', 'documents')} to "
        f"{written[0].parent if written else coverage_source()}.",
        fg=typer.colors.GREEN,
        err=True,
    )


@app.command("verify")
def verify(
    archive: str = typer.Argument(
        ..., metavar="ARCHIVE", help="Backup archive written by 'recoverage backup' (.tar)"
    ),
    as_json: bool = typer.Option(
        False, "--json", help="Emit the verified archive description as a JSON object"
    ),
    no_color: bool = _no_color_option(),
) -> None:
    """Check every member of *archive* against its manifest, without restoring.

    The standalone proof for a scheduled job and for a drill: ``recoverage
    backup`` already verifies its own output, but an archive written by an
    older run, copied to another volume, or restored from a download has
    never been re-read since. This command is that re-read: it exits 1 and
    names the member when any size or digest disagrees, and exits 0 only
    when the archive is one a restore could load. It writes nothing and
    needs no ``RECOVERAGE_SNAPSHOTS`` selection, because it does not touch
    the portable snapshot directory.
    """
    from recoverage.backup import BackupError, verify_backup
    from recoverage.metrics import log_safe as _log_safe

    _use_utf8_stdout()
    _use_utf8_stderr()
    as_json = _json_on(as_json)
    _check_env_or_exit(json_output=as_json)
    try:
        info = verify_backup(_expanduser_path(archive, as_json=as_json))
    except BackupError as exc:
        _fail(f"Error: {exc}", str(exc), 1, as_json)
    if as_json:
        typer.echo(_archive_json(info, left_out=True))
        return
    _secho(
        f"Verified backup: {info.path}, {_counted(len(info.members), 'document', 'documents')}, "
        f"{info.total_bytes:,} bytes, taken {info.created}.",
        fg=typer.colors.GREEN,
        err=True,
    )
    if info.left_out:
        # Document-derived text: a path can carry a line break.
        lines = [f"  {_log_safe(' '.join(row))}" for row in info.left_out]
        typer.echo("\n".join(["Left out (back these up with the project):", *lines]), err=True)


@app.command("verify-backups")
def verify_backups(
    directory: str = typer.Argument(
        ...,
        metavar="DIRECTORY",
        help="Backup directory holding stamped archives to verify in full",
    ),
    as_json: bool = typer.Option(
        False, "--json", help="Emit the verified archive list as a JSON object"
    ),
    no_color: bool = _no_color_option(),
) -> None:
    """Verify every archive in DIRECTORY, not only the newest.

    Every stamped archive and every regular unstamped ``*.tar`` (the
    explicit ``--to`` rolling slot) is verified, in that order.

    The periodic re-proof a drill runs against the whole retention set:
    A corrupt older archive -- the one a logical-corruption restore would reach
    for -- stays invisible until that restore. This command exits 1 and
    names the first archive that fails, and exits 0 only when every
    stamped archive in the directory is one a restore could load. It
    writes nothing and needs no RECOVERAGE_SNAPSHOTS selection.
    """
    from recoverage.backup import BackupError, verify_all_backups

    _use_utf8_stdout()
    _use_utf8_stderr()
    as_json = _json_on(as_json)
    _check_env_or_exit(json_output=as_json)
    path = _expanduser_path(directory, as_json=as_json)
    try:
        archives = verify_all_backups(path)
    except BackupError as exc:
        _fail(f"Error: {exc}", str(exc), 1, as_json)
    if as_json:
        typer.echo(_dumps({"directory": str(path), "verified": [p.name for p in archives]}))
        return
    _secho(
        f"Verified {len(archives)} backup archive(s) in {path}.",
        fg=typer.colors.GREEN,
        err=True,
    )


@app.command("check-backup")
def check_backup(
    directory: str = typer.Argument(
        ...,
        metavar="DIRECTORY",
        help="Backup directory holding stamped archives",
    ),
    max_age_hours: str = typer.Option(
        str(_BACKUP_OVERDUE_HOURS),
        "--max-age-hours",
        metavar="HOURS",
        help="Hours the newest archive may be old before this is a failure "
        f"(default: {_BACKUP_OVERDUE_HOURS})",
    ),
    as_json: bool = typer.Option(
        False, "--json", help="Emit the freshness result as a JSON object"
    ),
    no_color: bool = _no_color_option(),
) -> None:
    """Refuse when DIRECTORY has no fresh stamped backup.

    The monitor a scheduled backup job needs: the job itself exits 0 when it
    runs, so a job that stops running fails nothing. This command exits 1
    when the newest stamped archive in DIRECTORY is older than
    --max-age-hours, when the directory holds none, or when it does not
    exist, naming the directory and the age so a cron alert says where the
    backup was expected. It reads the newest archive's stamped instant
    (not its mtime) and verifies every stamped archive; it writes nothing and
    needs no RECOVERAGE_SNAPSHOTS selection.
    """
    from recoverage.backup import BackupError, check_backup_freshness

    _use_utf8_stdout()
    _use_utf8_stderr()
    as_json = _json_on(as_json)
    _check_env_or_exit(json_output=as_json)
    path = _expanduser_path(directory, as_json=as_json)
    try:
        limit = _checked_max_age_hours(max_age_hours, as_json)
        check_backup_freshness(path, max_age_hours=limit)
    except BackupError as exc:
        _fail(f"Error: {exc}", str(exc), 1, as_json)
    if as_json:
        typer.echo(_dumps({"directory": str(path), "fresh": True}))
        return
    _secho(
        f"Backup fresh: {path} holds a verified archive within {limit:g}h.",
        fg=typer.colors.GREEN,
        err=True,
    )


@app.command("restore-drill")
def restore_drill(
    archive: str = typer.Argument(
        ..., metavar="ARCHIVE", help="Backup archive to drill-restore (.tar)"
    ),
    into: str = typer.Option(
        ...,
        "--into",
        metavar="DIR",
        help="Fresh drill directory to restore into (required; must be empty)",
    ),
    as_json: bool = typer.Option(
        False, "--json", help="Emit the restored documents as a JSON object"
    ),
    no_color: bool = _no_color_option(),
) -> None:
    """Prove *archive* restores, into a fresh drill directory, serving nothing live.

    The restore drill :func:`recoverage.backup.drill_restore` backs:
    a verified restore into an empty directory, never the live snapshot
    directory. ``RECOVERAGE_SNAPSHOTS`` is not read and not required: the
    drill directory is the restore target, chosen by the operator, so
    pointing it at the live directory by mistake is refused the same
    way a dirty drill directory is. The restored copy is then read back
    through the same coverage loader the dashboard serves, so a restore
    that lands bytes the reader refuses is a drill failure, not a green
    exit. Exits 1 on a corrupt archive, a dirty drill directory, or a
    restored set no reader can serve, naming the archive or directory
    so a scheduled drill says what it failed to prove.
    """
    from recoverage.backup import BackupError, drill_restore

    _use_utf8_stdout()
    _use_utf8_stderr()
    as_json = _json_on(as_json)
    _check_env_or_exit(json_output=as_json)
    archive_path = _expanduser_path(archive, as_json=as_json)
    drill_dir = _expanduser_path(into, as_json=as_json)
    try:
        written = drill_restore(archive_path, drill_dir)
    except BackupError as exc:
        _fail(f"Error: {exc}", str(exc), 1, as_json)
    try:
        snapshots, unreadable, _versions = snapshot_set(drill_dir)
    except (OSError, ValueError) as exc:
        _fail(
            f"Error: restored drill at {drill_dir} cannot be read: {exc}",
            f"restored drill at {drill_dir} cannot be read: {exc}",
            1,
            as_json,
        )
    if unreadable:
        details = "; ".join(f"{name}: {reason}" for name, _t, reason in unreadable)
        _fail(
            f"Error: restored drill at {drill_dir} has unreadable documents: {details}",
            f"restored drill at {drill_dir} has unreadable documents: {details}",
            1,
            as_json,
        )
    if not snapshots:
        _fail(
            f"Error: restored drill at {drill_dir} holds no readable coverage target",
            f"restored drill at {drill_dir} holds no readable coverage target",
            1,
            as_json,
        )
    if as_json:
        typer.echo(
            _dumps(
                {
                    "restored": len(written),
                    "target": str(drill_dir),
                    "documents": [p.name for p in written],
                    "targets": sorted(snapshots),
                }
            )
        )
        return
    _secho(
        f"Drill restored {_counted(len(written), 'document', 'documents')} to {drill_dir} "
        f"({_counted(len(snapshots), 'target', 'targets')}).",
        fg=typer.colors.GREEN,
        err=True,
    )


@app.command("open")
def open_cmd(
    port: str | None = typer.Option(
        None,
        "--port",
        "-p",
        metavar="PORT",
        help=f"Port of the running server (default: {config.DEFAULT_PORT}; env: RECOVERAGE_PORT)",
    ),
    bind: str | None = typer.Option(
        None,
        "--bind",
        metavar="ADDRESS",
        help="Address the running server is bound to (default: "
        f"{config.DEFAULT_BIND}; env: RECOVERAGE_BIND)",
    ),
    json_output: bool = typer.Option(
        False, "--json", help="Errors on stderr are a single JSON object"
    ),
    no_color: bool = _no_color_option(),
) -> None:
    """Open the dashboard in a browser.

    The port falls back to RECOVERAGE_PORT and the address to
    RECOVERAGE_BIND, the same defaults serve uses, so a deployment that
    moved the server off 127.0.0.1:8001 does not need every operator to
    remember the new address and port as well. A port of 0 is refused: it
    names the free port the server picked, which is in the banner serve
    printed and is not something this command can know.

    Warns on stderr, and opens the tab anyway, when nothing accepts a
    connection at that address.

    Writes nothing to stdout: the "Opening ..." line and every error are
    status, and status goes to stderr, so a caller reads the outcome from
    the exit code alone. Exits 1 when no browser could be launched, so a
    script or a container entrypoint that runs this and finds nothing open
    learns why.
    """
    json_output = _json_on(json_output)
    _check_env_or_exit(json_output=json_output)
    try:
        resolved_port = config.port() if port is None else _checked_port(port)
    except config.ConfigError as exc:
        _fail(f"Error: {exc}", str(exc), 2, json_output)
    if resolved_port == config.MIN_PORT:
        source = "RECOVERAGE_PORT" if port is None else "--port"
        message = (
            f"{source} 0 is not an address: it asks the server for a free "
            "port of the OS's choosing. Open the URL from the serve banner, or "
            "pass the port it printed."
        )
        _fail(f"Error: {message}", message, 2, json_output)
    try:
        resolved_bind = config.bind() if bind is None else config.validate_bind(bind, "--bind")
    except config.ConfigError as exc:
        _fail(f"Error: {exc}", str(exc), 2, json_output)
    # The same rule `serve` opens its own tab with, so a deployment that moved
    # off loopback lands on the server that is actually listening.
    url = dashboard_url(resolved_bind, resolved_port)
    # Status, not data, so it goes to stderr like `regen`'s progress line and
    # the refusal beside it.  A caller reading stdout got "Opening <url>" even
    # when no browser was launched and the command exited 1, so a script that
    # treated a non-empty stdout as success read a headless container entrypoint
    # as an opened dashboard.
    _secho(f"Opening {url}", err=True)
    # A deferred probe, not a refusal: the reader may be about to start the
    # server, and the tab then loads on its first retry. Without it, a
    # typo'd port or a dashboard that is not running opened a tab that could
    # only fail, under an exit 0. The probe waits: a tab handed to the
    # browser before the listener accepts resolves to a connection-refused
    # page the reader must reload by hand. `_open_when_listening` also
    # dedupes by URL (see `_OPENED_URLS`): a retry of this command inside
    # the retention window finds the tab this process already opened and
    # launches nothing a second time.
    if not _is_listening(url):
        _secho(
            f"warning: nothing is listening at {url} yet; start the dashboard with "
            "'recoverage serve'. It will open when the server is ready.",
            fg=typer.colors.YELLOW,
            err=True,
        )
        _open_when_listening(url)
        return
    # The URL claim is the dedup for a retried `open`: a second execution
    # inside the retention window finds the tab this process already
    # opened and launches nothing. The claim precedes the launch for the
    # same reason `_open_when_listening` claims before it launches, and a
    # failed launch releases it, so a retry of a failure retries for real.
    if not _claim_opened_url(url):
        return
    if not open_browser(url):
        _release_opened_url(url)
        message = (
            f"no browser available to open {url}. Open the URL by hand, "
            "or check that a desktop opener (xdg-open, open) is installed."
        )
        _fail(f"Error: {message}", message, 1, json_output)


@app.command("config")
def config_cmd(
    as_json: bool = typer.Option(
        False, "--json", help="Emit the resolved settings as a JSON object"
    ),
    no_color: bool = _no_color_option(),
) -> None:
    """Print the configuration serve would start with, without binding a port.

    The values come from the same merge and validation serve runs, over the
    environment: this command declares no setting flags, so a flag given to
    serve on the command line is not a value it can see or check. It
    preflights the deployment that configures serve through RECOVERAGE_*; to
    preflight one that passes flags in argv, read the answers back from a
    serve that starts and stops on them. The token is reported as set or
    unset; its value is never printed.

    It is a preflight, so it also ends the way serve ends: the same
    network-bind refusal (exit 1) and the same CORS warnings, after the
    values. A check that exited 0 for a configuration serve refuses is a
    deployment that finds out at boot instead of at the check.

    A port of 0 prints as 0: it is the configured value, and the free port
    serve binds in its place is a different one on every run. The banner
    that run prints is where the real number is.
    """
    _use_utf8_stdout()
    _use_utf8_stderr()
    as_json = _json_on(as_json)
    resolved = _resolve_serve_config(json_output=as_json)
    settings = resolved.render()
    if as_json:
        typer.echo(_dumps(settings))
    else:
        for key, value in settings.items():
            typer.echo(f"{key}={value}")
    for warning in _cors_warnings(resolved.cors, resolved.cors_origins_requested):
        _secho(warning, fg=typer.colors.YELLOW, err=True)
    for warning in _ack_warnings(resolved.bind, resolved.allow_remote):
        _secho(warning, fg=typer.colors.YELLOW, err=True)
    for warning in _snapshot_warnings(resolved.snapshots):
        _secho(warning, fg=typer.colors.YELLOW, err=True)
    refusal = _remote_bind_gate(resolved.bind, resolved.allow_remote, resolved.token)
    if refusal is not None:
        # The settings are already on stdout (the preflight data); the
        # refusal is the error, so in JSON mode it is the one stderr object
        # appended after them, not a bare prose line beside JSON on stdout.
        if as_json:
            _write_error("failure", refusal, "")
            raise typer.Exit(1) from None
        _secho(refusal, fg=typer.colors.RED, err=True)
        raise typer.Exit(1)


@app.command("schema")
def schema_cmd(
    command: list[str] | None = typer.Argument(
        None, help="Command path to include. Other commands are omitted."
    ),
    no_color: bool = _no_color_option(),
) -> None:
    """Print the clispec 0.3 JSON document for this CLI.

    The document is JSON even when ``-o text`` is set. It reads no project,
    no token, and no network.
    """
    from recoverage.clispec import build_schema

    path = " ".join(command or [])
    document = build_schema(path or None)
    if path and not document["commands"]:
        _fail(
            f"Error: no command matches {path!r}.",
            f"no command matches {path!r}",
            2,
            True,
            kind="usage",
        )
    typer.echo(_dumps(document))


def _ops_logging(ctx: typer.Context) -> None:
    """Give ``ops serve`` the dashboard's log format at ``RECOVERAGE_LOG_LEVEL``.

    Without a handler, rebrew's server drops its INFO access lines and every
    WARNING reaches stderr bare through ``logging.lastResort``: no stamp, no
    level, no logger.  ``ops call`` keeps that bare stderr, which carries only a
    failure the worker could not classify.
    """
    if ctx.invoked_subcommand != "serve":
        return
    try:
        level = config.log_level()
    except config.ConfigError as exc:
        # A global `-o json` names structured output for the whole
        # invocation, ops included: the refusal is the one stderr envelope,
        # not prose, with the ops worker's own exit code.
        from recoverage.ops import EXIT_ERROR

        _fail(
            f"Error: {exc}",
            str(exc),
            EXIT_ERROR,
            _json_on(False) or _argv_requests_json(),
        )
    _configure_logging(level)


# The op worker is a group of its own so `ops call` reads as one command path
# while the backend's wire names stay `recoverage.<op>`. Imported lazy, at the
# mount: ``ops`` no longer imports this module (it renders through
# ``recoverage.logging_setup``), so the mount is the one edge left, and it runs after
# every name here is bound.
from recoverage.ops import app as _ops_app  # noqa: E402  # the lazy mount above

app.add_typer(_ops_app, name="ops", callback=_ops_logging)


# Group flags that answer the invocation themselves, so ``recoverage --help``
# must not grow a subcommand behind them.
_GROUP_TERMINAL_FLAGS = frozenset(
    {"-h", "--help", "--version", "-V", "--show-completion", "--install-completion"}
)


def _argv_with_default_command(argv: list[str]) -> list[str]:
    """Bare ``recoverage`` runs ``serve``.

    The dashboard is the only thing most invocations want, and it is the one
    a user types in a rebrew project directory without thinking — the way
    ``rebrew`` itself runs its action when no subcommand is named.  The
    subcommand stays the only spelling with flags (``recoverage serve
    --port 9000``), because the flags belong to ``serve`` and a group that
    declared them too would carry two option tables that can disagree.  A
    command line carrying only group flags has a subcommand appended after
    them (click parses the two in either order) and ``recoverage --no-color``
    serves the dashboard.  ``-o``/``--output`` take a value, so that value is
    not a command.  A flag that ends the invocation on its own, and any real
    command token, is left exactly as it came, so ``recoverage --help`` still
    prints the help and not a server.
    """
    args = argv[1:]
    if any(arg in _GROUP_TERMINAL_FLAGS for arg in args):
        return argv
    skip_value = False
    for arg in args:
        if skip_value:
            skip_value = False
            continue
        if arg in {"-o", "--output"}:
            skip_value = True
            continue
        if not arg.startswith("-"):
            return argv
    if skip_value:
        return argv
    return [*argv, "serve"]


_rich_pipe_closed = contextvars.ContextVar("_rich_pipe_closed", default=False)


def _arm_rich_pipe_report() -> Any:
    """Note a Rich ``on_broken_pipe`` exit so ``main`` can report it.

    Rich's help renderer handles a closed pipe itself: it points stdout at
    ``/dev/null`` and exits 1, which erases every other mark the report
    below looks for.  Wrapping the method (and restoring it afterwards)
    records that the exit was a truncation; the original still runs, so the
    devnull redirect and the exit are unchanged.
    """
    with contextlib.suppress(Exception):
        from rich.console import Console

        original = Console.on_broken_pipe
        if getattr(original, "_recoverage_hook", False):
            return None

        def noted(self: Any, _orig: Any = original) -> Any:
            _rich_pipe_closed.set(True)
            return _orig(self)

        noted._recoverage_hook = True  # ty: ignore[missing-attribute]
        Console.on_broken_pipe = noted
        return original
    return None


def _stdout_pipe_closed(saved: Any) -> bool:
    """Whether the original stdout stream behind ``app()`` hit a closed pipe.

    Typer's standalone runner converts a ``BrokenPipeError`` raised while a
    command writes into a silent ``SystemExit(1)`` and swaps ``sys.stdout``
    for its flush-pacifying wrapper, so the ``except BrokenPipeError`` arm
    below never sees the console case (only a caller that raises straight
    out of ``app()`` reaches it).  Three marks survive that conversion: the
    Rich hook above, the swapped-in wrapper (which only the runner's
    closed-pipe arm installs), and a flush of the saved original stream,
    whose buffer still holds the write the pipe refused.  A healthy stream
    flushes clean, so a command that exits 1 for its own reason never reads
    as truncated.
    """
    if _rich_pipe_closed.get():
        return True
    current = sys.stdout
    if current is not saved and type(current).__name__ == "PacifyFlushWrapper":
        return True
    flush = getattr(saved, "flush", None)
    if flush is None:
        return False
    try:
        flush()
    except BrokenPipeError:
        return True
    except OSError, ValueError:
        return False
    return False


def main() -> None:
    """The ``recoverage`` console script: default the subcommand, then run it.

    A bare invocation (flags only, no subcommand) serves the dashboard, so
    ``recoverage`` and ``recoverage serve`` are the same command. Exits 0 on a
    clean ``SIGINT``/``SIGTERM`` stop, 1 on a failed command, 2 on a
    misconfiguration.
    """
    sys.argv = _argv_with_default_command(sys.argv)
    token = _invoked_argv.set(tuple(sys.argv[1:]))
    saved_stdout = sys.stdout
    rich_original = _arm_rich_pipe_report()
    try:
        app()
    except SystemExit as exc:
        # Typer's runner already turned a closed-pipe write into this exit
        # (see _stdout_pipe_closed); report the truncation the same way the
        # direct BrokenPipeError arm below does, instead of a silent 1.
        if exc.code != 1 or not _stdout_pipe_closed(saved_stdout):
            raise
        with contextlib.suppress(OSError, ValueError):
            if _json_on(False) or _argv_requests_json():
                _write_error("failure", "output pipe closed (broken pipe)", "")
            else:
                sys.stderr.write("recoverage: output pipe closed (broken pipe)\n")
        with contextlib.suppress(OSError, ValueError):
            fd = os.open(os.devnull, os.O_WRONLY)
            try:
                target = saved_stdout.fileno()
                os.dup2(fd, target)
            finally:
                with contextlib.suppress(OSError):
                    os.close(fd)
        raise SystemExit(1) from None
    except BrokenPipeError:
        # Downstream closed the pipe early (e.g. `recoverage export | head`):
        # the interpreter flushes stdout at exit and would print a spurious
        # "Exception ignored" traceback.  Point stdout's fd at devnull so the
        # final flush succeeds (no-op when stdout has no real fd), then report
        # the truncation with a non-zero status.
        # The open is inside the suppress because it is as fallible as the dup2
        # beside it (a sandbox or a stripped container with no /dev/null, a
        # full descriptor table), and an OSError from it would escape this
        # handler and replace the exit status with a traceback: the one path
        # whose whole job is to report a clean truncation.
        # Message first: a silent exit 1 leaves a pipeline consumer with no
        # reason for the truncated data.  Stderr, not stdout -- stdout is the
        # pipe that just closed.  In JSON mode the truncation is the one
        # error object appended as the last stderr line, like every other
        # failure of a JSON command; prose beside it is the mix-up the
        # envelope exists to prevent.
        with contextlib.suppress(OSError, ValueError):
            if _json_on(False) or _argv_requests_json():
                _write_error("failure", "output pipe closed (broken pipe)", "")
            else:
                sys.stderr.write("recoverage: output pipe closed (broken pipe)\n")
        with contextlib.suppress(OSError, ValueError):
            fd = os.open(os.devnull, os.O_WRONLY)
            try:
                os.dup2(fd, sys.stdout.fileno())
            finally:
                with contextlib.suppress(OSError):
                    os.close(fd)
        raise SystemExit(1) from None
    finally:
        if rich_original is not None:
            with contextlib.suppress(Exception):
                from rich.console import Console

                Console.on_broken_pipe = rich_original
        _rich_pipe_closed.set(False)
        _invoked_argv.reset(token)
