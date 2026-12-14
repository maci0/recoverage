"""The op worker the relumea backend dispatches coverage calls to.

The backend names each call ``recoverage.<op>`` with a JSON request and reads a
JSON reply (contract: the backend's ``internal/engines/recoverage`` package and
its generated ``contracts/dispatch/recoverage.schema.json``).  Four ops are
answered here:

``recoverage.coverage_plan`` lists the staged coverage inputs a retained
snapshot carries, including absences, so the backend can plan a build before
one runs.

``recoverage.coverage_gate`` compares one target's sections with a threshold
and replies with the verdict document ``recoverage check --json`` prints.  A
threshold no section meets is still a reply: the gate result is data, not a
refusal.

``recoverage.coverage_map`` returns the dashboard's section cells and their
canonical statistics for one target.

``recoverage.coverage_export`` renders one target as JSON, CSV, Markdown or a
``decomp.dev`` report and replies with the body a redirected
``recoverage export`` writes (the ``decomp.dev`` format has no CLI export
equivalent), so the backend serves recoverage's formatting instead of a
second copy of it.

Two transports: ``recoverage ops call <op>`` reads the request on stdin and
writes the reply on stdout; a refusal writes ``{"error", "code", "detail", "status"}``
on stdout and exits ``EXIT_ERROR``.  ``recoverage ops serve`` answers
``POST /<op>`` over HTTP with rebrew's ops server (bearer token, host check,
concurrency bound, ``/health``), calling the same :func:`dispatch`.

A request names an absolute ``project_dir`` and the ``sha256`` of a target's
binary; the target is resolved through rebrew's project config, the same rule
the CLI's target names follow.  With ``--workspace`` configured the project
path must resolve inside it.
"""

from __future__ import annotations

import contextvars
import hashlib
import json
import logging
import math
import os
import re
import socketserver
import sys
import threading
import typing
import unicodedata
from dataclasses import MISSING, dataclass, field, fields, is_dataclass, replace
from decimal import Decimal
from pathlib import Path
from typing import Any, override
lazy from collections.abc import Callable, Mapping

import typer
lazy from rebrew.config import worker_address_comments
lazy from rebrew.coverage.toml import CoverageTomlError
lazy from rebrew.errors import OpsError as RebrewOpsError
lazy from rebrew.errors import WorkerAddressCommentPatternError
lazy from rebrew.ops import RetainedFile as RebrewRetainedFile
lazy from rebrew.ops import WorkerConfig as RebrewWorkerConfig
lazy from rebrew.ops import retained_target_snapshot
lazy from rebrew.utils import portable_path_parts
lazy from rebrew.workspace import CONFIG_NAME

from recoverage import config as _config
from recoverage.config import RecoError, json_depth_exceeds
lazy from recoverage import metrics, reporting
lazy from recoverage._paths import project_override
lazy from recoverage.logging_setup import log_safe as _log_safe

__all__ = [
    "COVERAGE_NOT_FOUND",
    "DEFAULT_CONCURRENCY",
    "DETAIL_MAX_CHARS",
    "ENGINE_ERROR",
    "EXIT_ERROR",
    "HOST_ENV",
    "INVALID_REQUEST",
    "MAX_CONCURRENCY",
    "MAX_REPLY_BYTES",
    "MAX_REQUEST_BYTES",
    "MIN_TOKEN_BYTES",
    "OPS",
    "PORT_ENV",
    "SOURCE_REFUSED",
    "TARGET_NOT_FOUND",
    "TOKEN_ENV",
    "UNKNOWN_OP",
    "ConflictError",
    "ExportRequest",
    "GateRequest",
    "InvalidRequestError",
    "MapRequest",
    "NotFoundError",
    "Op",
    "OpsError",
    "PlanRequest",
    "RetainedFile",
    "RetainedRequest",
    "SourceRefusedError",
    "WorkerConfig",
    "app",
    "call_command",
    "confined_dir",
    "coverage_export",
    "coverage_gate",
    "coverage_map",
    "coverage_plan",
    "dispatch",
    "dispatch_json",
    "encode_wire_value",
    "error_body",
    "parse_request",
    "project_root",
    "serve_command",
    "set_ops_json_output",
]

_log = logging.getLogger("recoverage")

#: Exit code of a refusal.
EXIT_ERROR = 2

#: Whether the mounted root callback asked for JSON output. ``cli`` stores
#: its ``-o``/``--json`` choice here at parse time (the same contextvar
#: ``cli`` itself reads, kept in ``ops`` because ``cli`` imports this
#: module at its mount and the reverse edge would cycle): ``ops serve``
#: startup refusals and ``ops call``'s pre-reply refusals then answer in
#: the stderr error envelope a global ``-o json`` names for the whole
#: invocation, instead of prose beside an explicit JSON request. Text
#: mode is unchanged. A standalone ``ops.app`` run (tests driving this
#: module's own Typer) never sets it, so it stays prose there.
_ops_json_output: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "recoverage_ops_json_output", default=False
)


def set_ops_json_output(enabled: bool) -> None:
    """Store the mounted root callback's -o json choice for this worker.

    The public spelling of the contextvar write above: cli (which
    imports this module at its mount, so the reverse edge would cycle)
    calls this at parse time instead of reaching for the private var.
    """
    _ops_json_output.set(enabled)


#: Largest request body accepted: the dispatch contract's ``max_request_bytes``
#: and rebrew's HTTP intake bound.  A retained request carries its file manifest,
#: coverage-input readset and verification records, one entry per staged file.
MAX_REQUEST_BYTES = 16 << 20

#: Largest reply written.  The backend reads at most this much (its
#: ``dispatch.MaxReply``), so a larger reply is refused here, with a reason.
MAX_REPLY_BYTES = 64 << 20

#: Detail characters kept from a failure.
DETAIL_MAX_CHARS = 400

INVALID_REQUEST = "invalid-request"
UNKNOWN_OP = "unknown-op"
TARGET_NOT_FOUND = "target-not-found"
COVERAGE_NOT_FOUND = "coverage-not-found"
ENGINE_ERROR = "engine-error"
SOURCE_REFUSED = "source-refused"

_SHA256 = re.compile(r"[0-9a-f]{64}\Z")

#: Serializes the portable-document read in :func:`_target_snapshot`.
#:
#: ``documents`` caches one directory in a single process-wide slot, so two
#: concurrent ops naming different projects evict each other on every call:
#: each load re-parses the whole directory and the memo its caller was keyed
#: on never hits again (proven: 469 of 480 alternating reads re-parsed).
#: Holding this lock across ``snapshot_set``/``refused`` makes the
#: eviction pay once per project switch instead of once per request, and the
#: readers answer from one load instead of straddling an eviction.
#: The live path keys its own per-project cache in rebrew and is unaffected:
#: the read returns the cached view there without re-parsing, so the lock
#: is held only across a stat-and-poll, never across a build.  This lock is
#: the outermost acquisition in an op; nothing it guards acquires it back.
_SNAPSHOT_LOCK = threading.Lock()

#: The largest finite IEEE-754 double, the inclusive bound ``_decode``
#: applies to a ``float`` field: finite, unlike ``inf``, which is what
#: ``json`` turns an out-of-range spelling such as ``1e999`` into.
_MAX_FINITE_FLOAT = 1.7976931348623157e308

#: Compiled once at import rather than per allowed-hosts entry. The port
#: is a real port, not any five digits: ``:0`` and ``:99999`` name no
#: listener, and the rebrew server compares the request's Host against
#: this list verbatim, so accepting them would allow-list a spelling no
#: client can legitimately send while refusing nothing.
_ALLOWED_HOST = re.compile(
    r"[a-z0-9][a-z0-9.-]*(?::(?:[1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}"
    r"|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5]))?"
)


class OpsError(RecoError):
    """A refusal: a detail safe to show, a stable code, and an HTTP status.

    ``detail`` is the same text ``str(error)`` carries, stored as an
    attribute so a consumer embedding this SDK can branch on the code and
    render the detail without parsing the exception's ``args``.  The
    ``_dispatch`` envelope reads it from here rather than from ``args[0]``,
    so the stored text and the shown text cannot drift when a subclass
    prefixes its message (see ``SourceRefusedError``).
    """

    def __init__(self, detail: str, *, code: str = ENGINE_ERROR, status: int = 500) -> None:
        super().__init__(detail)
        self.detail = detail
        self.code = code
        self.status = status


class InvalidRequestError(OpsError):
    """The request was malformed or failed validation (HTTP 400)."""

    def __init__(self, detail: str) -> None:
        super().__init__(detail, code=INVALID_REQUEST, status=400)


class NotFoundError(OpsError):
    """The named op, target, or coverage was not found (HTTP 404)."""

    def __init__(self, detail: str, *, code: str) -> None:
        super().__init__(detail, code=code, status=404)


class SourceRefusedError(OpsError):
    """A target source rebrew refuses to read for coverage, named by file and line (HTTP 422)."""

    def __init__(
        self,
        reason: str,
        *,
        root: Path | None = None,
        source: tuple[str, int | None] | None = None,
    ) -> None:
        super().__init__(
            f"a source cannot be read for coverage: {reason}", code=SOURCE_REFUSED, status=422
        )
        self.reason = reason
        self.location: tuple[str, int | None] | None = None
        if root is None or source is None:
            return
        path, line = source
        try:
            file = (root / path).resolve().relative_to(root.resolve()).as_posix()
        except OSError, ValueError, RuntimeError:
            return
        if portable_path_parts(file):
            self.location = file, line if type(line) is int and line > 0 else None


class ConflictError(OpsError):
    """The request conflicts with retained evidence state (HTTP 409)."""

    def __init__(self, detail: str) -> None:
        super().__init__(detail, code="coverage-input-invalid", status=409)


# Rebrew's retained-snapshot confinement (rebrew.coverage.input_contract.confined_snapshot_config)
# refuses any path whose text holds a backslash, which is every Windows path. The managed scope
# is glibc linux x86_64 (pyproject.toml, [tool.uv]), so retained operations are not served on
# Windows and the refusal names the platform instead of the unsupported path.
_ON_WINDOWS = sys.platform == "win32"
_RETAINED_ON_WINDOWS = (
    "retained snapshot operations are not supported on Windows: the pinned rebrew refuses "
    "every project path that holds a backslash"
)


def _invalid(detail: str) -> OpsError:
    return InvalidRequestError(detail)


#: The line terminators no log line or reply detail may carry, folded to a
#: space before the ASCII-whitespace collapse below: CR, LF, and the
#: Unicode line/paragraph separators every viewer breaks on.  ``str.split()``
#: with no argument folds far more than these: it also splits on a
#: non-breaking space, so a detail made of one (``"a\u00a0b"``) was rewritten
#: to ``"a b"`` and a detail that was only one became empty, misquoting the
#: exception it exists to carry.  Splitting on ASCII whitespace only keeps
#: the one-line rule and leaves every other space the text spelled.
_BOUNDED_FOLD = str.maketrans(dict.fromkeys("\r\n\u2028\u2029", " "))
_BOUNDED_ASCII_WS = re.compile(r"[ \t\r\n\f\v]+")


def _bounded(text: str) -> str:
    """*text* on one line, cut at :data:`DETAIL_MAX_CHARS`.

    The cut never lands inside a grapheme cluster: a base character whose
    combining mark, format character (ZWJ/ZWNJ) or emoji modifier follows it
    keeps its continuation, so an NFD-spelled detail, a ZWJ emoji sequence or
    a skin-tone modifier is never severed from the glyph it belongs to.  The
    result may run a few code points past :data:`DETAIL_MAX_CHARS` to keep
    that continuation, the cheaper trade than a severed mark re-colouring or
    re-accenting nothing.

    The one-line collapse splits on ASCII whitespace plus the Unicode
    line terminators (folded above), never on ``str.split()``'s Unicode
    set, so a detail holding a non-breaking space keeps it instead of
    reading back as an ordinary space.
    """
    from recoverage.reporting import truncate_text

    folded = text.translate(_BOUNDED_FOLD)
    # Collapse runs of ASCII whitespace (already folded to spaces above
    # for the line terminators) by splitting on the ASCII set only, so a
    # non-breaking space inside the text never becomes a word break.
    collapsed = [part for part in _BOUNDED_ASCII_WS.split(folded) if part]
    return truncate_text(" ".join(collapsed), DETAIL_MAX_CHARS)


def error_body(
    code: str, detail: str, status: int, *, location: tuple[str, int | None] | None = None
) -> bytes:
    """The refusal reply the transport writes, mirroring the HTTP error envelope."""
    reply = {"error": code, "code": code, "detail": detail, "status": status}
    if location is not None:
        file, line = location
        reply["file"] = file
        if line is not None:
            reply["line"] = line
    return json.dumps(reply).encode("utf-8")


# ── Worker configuration ───────────────────────────────────────────


@dataclass(frozen=True, kw_only=True)
class WorkerConfig:
    """Where the worker may read projects from.

    ``workspace`` is the directory every request ``project_dir`` must resolve
    inside; None means the request is trusted with any absolute path.
    """

    workspace: Path | None = None
    filestore: Path | None = None


def _flag_or_env(name: str, value: str | None) -> str | None:
    """An envvar-backed flag's resolved value, or None for "not supplied".

    Typer/click drops a set-but-empty ``RECOVERAGE_*`` variable for a
    ``str`` option with no default, so ``port``/``concurrency`` above read
    as unset (and were refused/refused-to-default) rather than as the
    malformed empty the dashboard's readers refuse. Worse, for ``host``
    and ``allowed_hosts``/``otlp_endpoint`` (options with a string
    default) the empty value is dropped in favour of that default, so
    ``RECOVERAGE_OPS_HOST=""`` silently bound loopback while the unit
    file believed it had named an address. Read the environment directly
    when the flag is absent, so the empty/padded spelling reaches the
    same validation a flag value does. An explicit flag wins, as before.
    """
    if value is not None:
        return value
    return os.environ.get(name)


def _refuse(message: str) -> typing.NoReturn:
    """A startup refusal: prose on stderr, or the JSON envelope under ``-o json``.

    *message* carries no ``Error: `` prefix in either mode: text writes it
    prefixed, JSON writes it bare as the envelope's ``message`` (the same
    split ``cli._fail`` keeps). Always ``EXIT_ERROR``, the ops wire
    contract's one refusal code.
    """
    if _ops_json_output.get():
        sys.stderr.write(
            json.dumps(
                {"error": {"kind": "usage", "message": message, "hint": ""}},
                separators=(",", ":"),
            )
            + "\n"
        )
        sys.stderr.flush()
    else:
        typer.secho(f"Error: {message}", fg=typer.colors.RED, err=True)
    raise typer.Exit(EXIT_ERROR)


def _existing_dir(value: Path | None, env_name: str, flag: str) -> Path | None:
    if value is None:
        # Typer/click drops a set-but-empty envvar for a ``Path`` option,
        # reading as unset: an empty workspace then reads as "no
        # workspace" (serve refuses it as missing, call trusts any
        # project path) and an empty filestore as no store, instead of
        # the startup refusal the dashboard's path readers give a
        # set-but-empty value. Read it directly so it is refused here,
        # naming the variable.
        raw = os.environ.get(env_name)
        if raw is not None:
            _refuse(
                f"{env_name}: set but empty or whitespace-bearing "
                "(unset it, or give it an absolute path to an existing directory)"
            )
        return None
    text = str(value)
    # ASCII-only trim, the config convention: a bare ``str.strip()`` also
    # removes Unicode spaces (U+00A0, U+2000-U+200A, U+3000), so a directory
    # whose name legitimately starts or ends with one was refused as
    # "whitespace-bearing" while the dashboard's path readers
    # (``config.strip_ascii_whitespace``) take the same spelling whole.
    stripped = _config.strip_ascii_whitespace(text)
    if stripped != text or not stripped:
        _refuse(
            f"{flag} (or {env_name}): set but empty or whitespace-bearing "
            "(unset it, or give it an absolute path to an existing directory)"
        )
    if not value.is_absolute() or not value.is_dir():
        _refuse(f"{flag} must be an absolute path to an existing directory: {value}")
    return value.resolve()


def confined_dir(config: WorkerConfig, text: str, what: str) -> Path:
    """The absolute directory *text*, resolved; inside the workspace when one is set."""
    path = Path(text)
    if not path.is_absolute():
        raise _invalid(f"{what} must be an absolute path")
    resolved = path.resolve()
    if config.workspace is not None and not resolved.is_relative_to(config.workspace):
        raise _invalid(f"{what} must be inside the worker workspace")
    return resolved


def project_root(config: WorkerConfig, project_dir: str) -> Path:
    """The rebrew project at *project_dir* (see :func:`confined_dir`)."""
    root = confined_dir(config, project_dir, "project_dir")
    if not (root / CONFIG_NAME).is_file():
        raise _invalid("project_dir is not a rebrew project (no rebrew-project.toml)")
    return root


# ── Requests (field names and required fields follow the backend's Go types)


@dataclass(frozen=True)
class RetainedFile:
    """One retained source file: its path in the snapshot and the object that holds its bytes."""

    path: str
    digest: str
    size: int
    key: str = ""
    url: str = ""


@dataclass(frozen=True, kw_only=True)
class RetainedRequest:
    """The retained snapshot a request names: its files, rebrew target and binary object."""

    files: list[RetainedFile] = field(default_factory=list)
    rebrew_target: str = ""
    binary_key: str = ""
    binary_url: str = ""
    coverage_input: dict[str, Any] = field(default_factory=dict)
    coverage_input_digest: str = ""
    verification_records: list[dict[str, Any]] = field(default_factory=list)


@dataclass(frozen=True, kw_only=True)
class GateRequest(RetainedRequest):
    """One target to gate: its project, its binary digest, and the threshold."""

    project_dir: str
    sha256: str
    min_coverage: float
    section: str = ""
    metric: str = "identified"


@dataclass(frozen=True, kw_only=True)
class PlanRequest:
    """Plan the readset for retained coverage inputs: a retained snapshot, no evidence envelope."""

    project_dir: str
    sha256: str
    files: list[RetainedFile]
    rebrew_target: str
    binary_key: str = ""
    binary_url: str = ""


@dataclass(frozen=True, kw_only=True)
class MapRequest(RetainedRequest):
    """One target to map."""

    project_dir: str
    sha256: str


@dataclass(frozen=True, kw_only=True)
class ExportRequest(RetainedRequest):
    """One target to render: its project, its binary digest, and the format."""

    project_dir: str
    sha256: str
    format: str


def _plain_decimals(value: Any, where: str = "value") -> Any:
    """*value* with every wire ``Decimal`` spelled back as a float.

    The passthrough envelope and verification records are handed to
    rebrew's digest code, which canonicalizes them with ``json.dumps``;
    restoring the pre-``Decimal`` wire types there keeps that path exactly
    as it was.  Only the ``float`` field keeps its exact ``Decimal``.
    Depth is already bounded by :func:`json_depth_exceeds` on the wire
    body, and Python-side callers contain no ``Decimal`` to restore.

    A non-finite number is refused rather than spelled back as a float:
    ``float(Decimal("1e999"))`` is ``inf`` (and the wire constants ``NaN`` /
    ``Infinity`` arrive as float ``nan``/``inf``), which ``json.dumps``
    then writes as the non-JSON tokens ``Infinity``/``NaN`` into the
    canonical bytes rebrew digests -- a digest no strict-JSON reader (the
    backend) can reproduce over the value it sent.  The envelope's own
    fields are all strings, bools and bounded ints, so a non-finite float
    anywhere inside is a corrupt manifest, refused at the wire like the
    ``float`` field's bound below.
    """
    if type(value) is Decimal:
        if not value.is_finite() or not -_MAX_FINITE_FLOAT <= value <= _MAX_FINITE_FLOAT:
            raise _invalid(f"{where} must be a number")
        return float(value)
    if type(value) is float and not math.isfinite(value):
        raise _invalid(f"{where} must be a number")
    if type(value) is str:
        _refuse_unencodable_text(value, where)
        return value
    if type(value) is dict:
        for key in value:
            if type(key) is str:
                _refuse_unencodable_text(key, where)
        return {key: _plain_decimals(item, where) for key, item in value.items()}
    if type(value) is list:
        return [_plain_decimals(item, where) for item in value]
    return value


def _refuse_unencodable_text(value: str, where: str) -> None:
    """Refuse a string no filesystem encoding can carry, as a bad request.

    A JSON ``"\\ud800"`` escape decodes (in Python's ``json``) to a lone
    high surrogate: not a character any strict-JSON peer can send (Go
    replaces a lone surrogate with U+FFFD on decode), and one
    ``Path.resolve()`` raises ``UnicodeEncodeError`` on — which reached
    the ``except Exception`` arm in :func:`_answer` and answered 500
    engine-error, with the traceback but no bad-request verdict, for
    what is malformed input.  Refused here, at the decoder every
    request string passes through, so the verdict is the 400 every
    sibling refusal answers.  The ``surrogateescape`` range
    U+DC80..U+DCFF is NOT refused: it is a legal filename byte spelled
    as text (the dashboard's ``fs_text_bytes`` inverse), and
    ``Path`` operations carry it back to that byte.
    """
    try:
        value.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        raise _invalid(f"{where} must be encodable text") from None


def _decode(value: Any, hint: Any, where: str) -> Any:
    """Check one JSON value against the field type *hint*."""
    if hint is str:
        if type(value) is not str:
            raise _invalid(f"{where} must be a string")
        _refuse_unencodable_text(value, where)
        return value
    if hint is int:
        if type(value) is not int:
            raise _invalid(f"{where} must be an integer")
        # The one int field is RetainedFile.size, a byte count: a negative
        # length is not a small file, it is a corrupt manifest, and a value
        # past every file an object store holds (2**63) cannot be the size
        # of the bytes the digest names either. Both reach rebrew staging
        # verbatim today; refuse them at the wire instead.
        if not 0 <= value < 2**63:
            raise _invalid(f"{where} must be a non-negative integer")
        return value
    if hint == list[RetainedFile]:
        if type(value) is not list:
            raise _invalid(f"{where} must be an array")
        return [parse_request(RetainedFile, item, f"{where}[{i}]") for i, item in enumerate(value)]
    if hint == dict[str, Any]:
        if type(value) is not dict:
            raise _invalid(f"{where} must be a JSON object")
        return _plain_decimals(value, where)
    if hint == list[dict[str, Any]]:
        if type(value) is not list or any(type(item) is not dict for item in value):
            raise _invalid(f"{where} must be an array of objects")
        return [_plain_decimals(item, where) for item in value]
    if hint is float:
        # A JSON integer is the same number: Go writes 50 for a whole
        # percentage and 87.5 for the rest. The bound is the largest finite
        # double, inclusive: a strict ``< 1e308`` refused 1e308 itself and
        # every finite double above ``1e308`` (``1.5e308`` converts fine),
        # while ``json`` parses ``1e999`` to ``inf`` and a huge int stays
        # past the bound without ``float()`` raising ``OverflowError`` out
        # of the decoder (the comparison never converts a huge int).
        # A ``Decimal`` arrives only from the wire parse in :func:`_answer`,
        # which reads every JSON fraction exactly; it stays exact here so
        # the gate compares the digits the backend sent, not the nearest
        # double (``57.500000000000000001`` once read back as ``57.5`` and
        # passed a section the typed bound fails).  Python-side callers
        # hand in ``int``/``float`` as before.
        if type(value) is Decimal:
            # ``is_finite`` first: measuring a NaN Decimal against the bound
            # raises ``InvalidOperation`` (signaling NaNs and quiet NaNs
            # alike) rather than answering False, which would escape as a
            # 500 instead of this refusal.
            if not value.is_finite() or not -_MAX_FINITE_FLOAT <= value <= _MAX_FINITE_FLOAT:
                raise _invalid(f"{where} must be a number")
            return value
        if type(value) not in (int, float) or not -_MAX_FINITE_FLOAT <= value <= _MAX_FINITE_FLOAT:
            raise _invalid(f"{where} must be a number")
        return float(value)
    return _invalid(f"{where} has an unsupported type")


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """One decoded JSON object, refused when it spells a key twice.

    ``json.loads`` keeps the last copy, so a field and the envelope digest over
    it could be read from two different spellings; rebrew refuses the same.
    """
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise _invalid(f"request repeats the key {_bounded(key)}")
        obj[key] = value
    return obj


_REQUEST_FIELDS: dict[type[Any], tuple[dict[str, Any], dict[str, Any], frozenset[str]]] = {}

#: Serializes the ``_REQUEST_FIELDS`` build. ``ops serve`` answers each
#: dispatch on its own rebrew worker thread, so a cold cache is raced:
#: two threads both miss, both call ``get_type_hints`` (which resolves and
#: lazily initializes the classes while other threads read the same
#: module), and both store — benign only because the GIL makes each store
#: atomic and the two schemas are identical. The lock makes the build
#: happen once, off the per-request path after warm-up: the read fast path
#: needs no lock, and a build is confined at startup.
_REQUEST_FIELDS_LOCK = threading.Lock()


def parse_request[T](cls: type[T], raw: Any, where: str = "request") -> T:
    """Build *cls* from a decoded JSON object, refusing unknown and missing fields."""
    if type(raw) is not dict:
        raise _invalid(f"{where} must be a JSON object")
    # ``get_type_hints`` resolves the whole annotation graph on every call;
    # the request models are fixed classes, so cache the resolved schema.
    # Concurrent cold calls build it once under the lock (see its definition);
    # the unsynchronized ``get`` is safe because a dict read and a whole-tuple
    # store are each atomic under the GIL, so a reader sees either no schema
    # (and takes the lock) or the finished one, never a partial entry.
    schema = _REQUEST_FIELDS.get(cls)
    if schema is None:
        with _REQUEST_FIELDS_LOCK:
            schema = _REQUEST_FIELDS.get(cls)
            if schema is None:
                if not is_dataclass(cls):
                    raise TypeError("request model must be a dataclass")
                known_fields = {spec.name: spec for spec in fields(cls)}
                schema = (
                    typing.get_type_hints(cls),
                    known_fields,
                    frozenset(known_fields),
                )
                _REQUEST_FIELDS[cls] = schema
    hints, known, known_names = schema
    # The known-name set is part of the cached schema: a retained request
    # decodes one ``parse_request`` per staged file, and rebuilding that set
    # (and a copy of the raw keys) per file was allocator work per item.
    unknown = sorted(key for key in typing.cast("dict[str, Any]", raw) if key not in known_names)
    if unknown:
        raise _invalid(f"{where} has unknown fields: {', '.join(unknown)}")
    values: dict[str, Any] = {}
    for name, spec in known.items():
        if name in raw:
            values[name] = _decode(raw[name], hints[name], f"{where}.{name}")
        elif spec.default is MISSING and spec.default_factory is MISSING:
            raise _invalid(f"{where} is missing {name}")
    return cls(**values)


# ── Target resolution and statistics ───────────────────────────────


#:_file_sha256 memo keyed on the binary's own stat stamp -- (dev, ino,
#:mtime_ns, ctime_ns or Windows birthtime_ns, size): dev+ino names the file (inode numbers are
#:per-device, so without dev two binaries on different mounts sharing an
#:inode, size and timestamps collide on one stamp and the second is
#:served the first's digest -- a wrong target, or a refused one), and
#:the times+size catch a rewrite in place.  A rebuild that rewrites a
#:binary moves the stamp and re-hashes, and an unchanged binary is not
#:re-read (and re-hashed) on every op.  The memo is the throughput half of
#:_resolve_target: the backend resolves a target by sha256 per call, so
#:without it each call re-reads every target binary in the project
#:before reaching the match (3 x 8 MiB binaries re-read and re-hashed
#:per call; the memo turns that into one stat per binary -- a work
#:count, not a wall-clock gain: no interleaved A/A samples are kept,
#:so no millisecond figure is claimed).  Bounded like server's
#:DLL_DATA memo: entries
#:past _FILE_HASH_MAX are dropped whole rather than evicted one by one,
#:so the map an attacker names through project_dir cannot grow without
#:bound; the stat is re-taken on every lookup, so a stale entry is
#:unreachable whatever the eviction policy.
_FILE_HASHES: dict[tuple[int, int, int, int, int], str] = {}
_FILE_HASH_LOCK = threading.Lock()
_FILE_HASH_MAX = 64
_StatStamp = tuple[int, int, int, int, int]


def _stat_stamp(st: Any, path: str = "") -> _StatStamp:
    # ``Any``: ``os`` is imported lazily in this module (PEP 810), and the
    # stat result is read field by field, never branched on its type.
    # ``st_dev`` belongs in the stamp beside ``st_ino``: inode numbers are
    # unique only within one filesystem, so two binaries on different
    # mounts with the same inode, size and timestamps would otherwise
    # collide here and serve one binary's digest for the other -- the
    # memo would pass a wrong-target verdict the hash exists to refuse.
    # The inode arm is ``_paths.stat_identity``'s: where ``st_ino`` is 0
    # (Windows ``stat``/``fstat``) the path spelling stands in, or two
    # binaries on one volume with equal stamps collide exactly as the
    # mounts above do.  A handle stamp (``fstat``, no path) passes ""
    # and stays comparable only to another handle stamp of the same file;
    # the memoizing comparison at the end re-stats by path and files
    # under the handle stamp, so a Windows path stamp (digest identity)
    # never equals a handle stamp (0) and the memo simply never hits
    # there -- a miss, not a wrong-target verdict.
    # On Windows ``st_ctime_ns`` means creation time through a path stat but
    # change time through ``fstat`` (CPython 3.15.2, windows-2025), so the two
    # stamps of one unchanged file disagree whenever the file was written after
    # it was created, and the memo is never filled.  Both report the same
    # ``st_birthtime_ns``, so Windows stamps carry that instead.
    from recoverage._paths import stat_identity

    ctime = st.st_birthtime_ns if _ON_WINDOWS else st.st_ctime_ns
    return (st.st_dev, stat_identity(st, path), st.st_mtime_ns, ctime, st.st_size)


def _file_sha256(path: Path) -> str:
    # Hash through one opened handle and stamp THAT handle (``fstat``), then
    # re-stamp it after the read.  Stamping by path before opening, as this
    # did, races a concurrent in-place rebuild: the stamp names the old
    # bytes, the handle reads a torn prefix-of-old/suffix-of-new mixture,
    # and the post-read path re-stat only suppressed the memo — the torn
    # digest was still returned and compared as the binary's identity, so
    # ``_resolve_target``/``_check_binary_sha256`` judged a file that never
    # existed.  A torn read (stamp moved under the handle) is retried onto
    # the now-current bytes instead of returned; only a read whose stamp
    # held across it is authoritative, and only it is memoized.  The retry
    # is bounded so a continuously rewritten path cannot wedge an op
    # thread hashing forever; on exhaustion an empty digest is returned,
    # which no validated 64-hex wanted value equals, so
    # _resolve_target/_check_binary_sha256 refuse a binary mid-rebuild
    # rather than resolving the torn mixture.
    try:
        st = path.stat()
    except OSError:
        st = None
    stamp: _StatStamp | None = _stat_stamp(st, str(path)) if st is not None else None
    if stamp is not None:
        with _FILE_HASH_LOCK:
            digest = _FILE_HASHES.get(stamp)
        if digest is not None:
            return digest
    spelled = ""
    stable = False
    for _attempt in range(3):
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            try:
                before = _stat_stamp(os.fstat(handle.fileno()))
            except AttributeError, OSError, TypeError, ValueError:
                before = None
            for chunk in iter(lambda: handle.read(1 << 20), b""):
                digest.update(chunk)
            try:
                after = _stat_stamp(os.fstat(handle.fileno())) if before is not None else None
            except AttributeError, OSError, TypeError, ValueError:
                after = None
            if before is not None and before == after:
                # A same-size in-place rewrite inside one coarse timestamp
                # tick leaves the stamp unchanged while the handle's bytes
                # change under it; re-reading the handle catches it (the
                # second pass must spell the same digest), where the stamp
                # pair alone cannot.
                handle.seek(0)
                second = hashlib.sha256()
                for chunk in iter(lambda: handle.read(1 << 20), b""):
                    second.update(chunk)
                stable = second.hexdigest() == digest.hexdigest()
            else:
                stable = before is None
        spelled = digest.hexdigest()
        stamp = before
        if stable:
            break
    if not stable:
        # No attempt read one file: return a digest no 64-hex wanted
        # value can equal, so _resolve_target/_check_binary_sha256
        # refuse this binary as mid-rebuild instead of resolving or
        # accepting a mixture that was never a file.  Not memoized.
        spelled = ""
    if stamp is not None and stable:
        # Memoize only a read whose handle stamp held across it; a digest
        # read through a moved stamp names no file that ever existed.
        try:
            now = path.stat()
        except OSError:
            now = None
        if now is not None and _stat_stamp(now, str(path)) == stamp:
            with _FILE_HASH_LOCK:
                if len(_FILE_HASHES) >= _FILE_HASH_MAX:
                    _FILE_HASHES.clear()
                _FILE_HASHES[stamp] = spelled
    return spelled


def _target_name(target: str) -> str:
    """A requested target name in the composition the snapshot keys use.

    Snapshots are keyed by the filename's target under NFC composition
    (``documents`` derives the key that way), and the dashboard brings every
    other spelling to NFC at ingestion (``server.coverage_for``, the CLI's
    ``-target``).  An ops request spells the name verbatim, so the NFD form
    a macOS-side caller sends missed the snapshot, the config table and the
    failure list alike and answered ``coverage-not-found`` for a target
    that is there.  ASCII — every target this tree's fixtures name — is a
    fixed point and skips the call, as ``server.section_key`` does.
    """
    return target if target.isascii() else unicodedata.normalize("NFC", target)


def _resolve_target(root: Path, sha256: str) -> str:
    """The target of *root* whose binary hashes to *sha256*."""
    from rebrew.config import check_project_address_comment_patterns
    from rebrew.workspace import read_config, target_binary, targets_table

    wanted = sha256
    if not _SHA256.match(wanted):
        raise _invalid("sha256 must be 64 lowercase hexadecimal characters")
    raw = read_config(root)
    check_project_address_comment_patterns(raw)
    for name, entry in targets_table(raw).items():
        binary = target_binary(root, entry)
        if binary is not None and binary.is_file() and _file_sha256(binary) == wanted:
            # The config's own spelling, verbatim: it is the name the
            # config joins on below, and respelling it here would strand
            # the join on a table keyed by the written form.  The joins
            # that need composition (``_check_binary_sha256``,
            # ``_target_snapshot``) normalize on their own side.
            return name
    raise NotFoundError(
        f"no target of project_dir has a binary with sha256 {wanted}",
        code=TARGET_NOT_FOUND,
    )


def _check_binary_sha256(root: Path, target: str, sha256: str) -> None:
    """Refuse when *target*'s current binary does not hash to *sha256*.

    Resolution and snapshot load are two reads of a live project a rebuild
    can land between: resolve hashes the binary that answers *sha256*,
    then ``_target_snapshot`` loads coverage for the resolved name. A
    rebuild in that window pairs the requested digest's verdict with the
    next build's snapshot, and the named-target spelling never resolves
    at all. Re-hashing after the load (memoized by ``_file_sha256``, so an
    unchanged binary costs one stat) refuses that pairing; a binary swapped
    after the recheck still yields a reply computed from the loaded
    snapshot, whose binary is the one just hashed.
    """
    from rebrew.workspace import read_config, target_binary, targets_table

    if not _SHA256.match(sha256):
        raise _invalid("sha256 must be 64 lowercase hexadecimal characters")
    # The config table spells its keys as written; the name arrives NFC
    # (``_target_name`` at the ops that resolve one), so an NFD config
    # spelling joins on composition here rather than missing the entry
    # and answering as though the digest matched no target.
    table = targets_table(read_config(root))
    entry = table.get(target)
    if entry is None and not target.isascii():
        wanted = unicodedata.normalize("NFC", target)
        entry = next(
            (
                value
                for name, value in table.items()
                if unicodedata.normalize("NFC", name) == wanted
            ),
            None,
        )
    binary = target_binary(root, entry) if entry is not None else None
    if binary is None or not binary.is_file() or _file_sha256(binary) != sha256:
        raise NotFoundError(
            f"no target of project_dir has a binary with sha256 {sha256}",
            code=TARGET_NOT_FOUND,
        )


def _target_snapshot(root: Path, target: str, sha256: str | None = None) -> Any:
    """Load one target, or refuse with the reason it is missing."""
    from recoverage.documents import relative_text, snapshot_set, source_refusal

    # Inside an op the request's project is authoritative: RECOVERAGE_SNAPSHOTS
    # selects the dashboard's portable exports, not this call's project.
    # _SNAPSHOT_LOCK serializes the reads that share documents' one
    # directory slot (see its definition): without it two concurrent ops for
    # different projects evict each other between reads, and every
    # alternating call re-parses both directories.  One snapshot_set read
    # returns snapshots and failures from one load; the refusal location is
    # read from that same load's cached view (documents.source_refusal re-enters
    # load_project_coverage's poll cache), never a second walk mid-op.
    with _SNAPSHOT_LOCK:
        try:
            with project_override(root):
                snapshots, failures, _versions = snapshot_set(root)
        except CoverageTomlError as exc:
            raise OpsError(
                f"cannot read coverage for project_dir: {relative_text(str(exc), root)}",
                code=ENGINE_ERROR,
            ) from exc
        # Snapshot keys and failure targets are NFC spellings (see
        # ``_target_name``); a caller that arrives here without one — a
        # direct ``_target_snapshot`` call, a trusted-envelope target — joins
        # on composition rather than missing a target that is there.
        target = _target_name(target)
        snapshot = snapshots.get(target)
        if snapshot is None:
            for _name, failed_target, reason in failures:
                if failed_target == target:
                    with project_override(root):
                        source = source_refusal(root, target)
                    if source is not None:
                        raise SourceRefusedError(reason, root=root, source=source)
                    raise OpsError(
                        f"coverage document for target {target} is unreadable: {reason}",
                        code=ENGINE_ERROR,
                    )
            raise NotFoundError(
                f"no coverage document for target {target}",
                code=COVERAGE_NOT_FOUND,
            )
    # Outside the lock: the snapshot is frozen, and the hash reads the
    # binary file, which no other op thread may be made to wait behind.
    if sha256 is not None:
        with project_override(root):
            _check_binary_sha256(root, target, sha256)
    return snapshot


def _trusted_snapshot(root: Path, target: str, trusted: Any) -> Any:
    from rebrew.config import load_config
    from rebrew.coverage.project import trusted_project_coverage
    from rebrew.metadata.bindings import SourceRefusal

    from recoverage.documents import relative_text

    try:
        return trusted_project_coverage(load_config(root, target=_target_name(target)), trusted)
    except SourceRefusal as exc:
        raise SourceRefusedError(
            relative_text(str(exc), root), root=root, source=(exc.path, exc.line)
        ) from exc


def _verified_ranges(trusted: Any) -> list[tuple[int, int]]:
    """Merged, sorted EXACT extents of *trusted*, built once per stats call."""
    from rebrew.metadata.functions import canonical_status

    # ``TrustedVerification`` is an untyped rebrew dataclass — ``va``/``size`` arrive
    # verbatim off the JSON wire and nothing re-validates them after
    # ``validate_coverage_execution`` (which authenticates the envelope's own
    # digest, so a caller holding the envelope can still shape the record).
    # A record whose ``va``/``size`` are not plain ints (str, list, None,
    # bool, float, NaN...) raises a bare ``TypeError`` out of the sort and
    # the ``va + size`` add below, landing as a 500 engine error.  Refuse it
    # up front: only an int extent is a function extent.  The status goes
    # through the same canonical fold ``bind`` applies, so a verdict spelled
    # ``exact`` (or padded) counts exactly as the binding that admitted it
    # does; a raw ``== "EXACT"`` skipped it and the section read 0 verified
    # bytes under a gate the binding had passed.
    extents: list[tuple[int, int]] = []
    for record in trusted.records:
        # Exact spelling first: records this tree writes already carry the
        # canonical spelling, so the fold (an lru_cache lookup per record
        # over a whole project's verification records) is paid only for a
        # spelling that is not already `EXACT`.  Output-identical: the
        # canonical fold maps `EXACT` to itself, and every other spelling
        # still goes through it below.
        status = record.status
        if type(status) is not str or (status != "EXACT" and canonical_status(status) != "EXACT"):
            continue
        va, size = record.va, record.size
        # Validate before the sort: a hostile ``va`` (str, list, None...) is not
        # orderable against an integer ``va``, and the extent arithmetic would
        # raise a bare ``TypeError`` instead of the documented refusal.
        if type(va) is not int or type(size) is not int:
            raise _invalid(f"verification record for {record.source!r} names a non-integer extent")
        # A non-positive size is an inverted or empty extent [va, va+size):
        # merging it yields a range whose end precedes its start, which the
        # byte walk then reads as covering nothing while the binding that
        # admitted it passed. Refuse it beside the non-integer arm.
        if size <= 0:
            raise _invalid(f"verification record for {record.source!r} names a non-positive extent")
        extents.append((va, va + size))
    extents.sort()
    ranges: list[list[int]] = []
    for start, end in extents:
        if ranges and start <= ranges[-1][1]:
            ranges[-1][1] = max(ranges[-1][1], end)
        else:
            ranges.append([start, end])
    return [(start, end) for start, end in ranges]


def _verified_section_bytes(
    section: Any, trusted: Any, ranges: list[tuple[int, int]] | None = None
) -> int:
    """Count exact cells only inside authenticated function extents."""
    if section.va is None:
        return 0
    if ranges is None:
        ranges = _verified_ranges(trusted)
    if not ranges:
        return 0
    covered: list[list[int]] = []
    # Only exact cells are consulted, so collect those first: sorting every
    # cell (the common case is exact being a minority of a section) buys an
    # order over cells that are then skipped. Cells arrive in ``start``
    # order (the writer sorts them, as ``server.cells_json`` relies on), so
    # the cursor walk below is served in collection order and the sort runs
    # only when a decrease proves this snapshot did not arrive sorted.
    exact: list[Any] = []
    append_exact = exact.append
    previous_start: int | None = None
    in_order = True
    for cell in section.cells:
        if cell.state != "exact":
            continue
        start = cell.start
        if previous_start is not None and start < previous_start:
            in_order = False
        previous_start = start
        append_exact(cell)
    if not in_order:
        exact.sort(key=lambda cell: cell.start)
    # Cells walk in ``start`` order, so ``lo`` never decreases: one cursor
    # over the merged ranges serves every cell instead of rescanning from
    # range zero per cell.
    section_va = section.va
    ranges_len = len(ranges)
    cursor = 0
    for cell in exact:
        lo, hi = section_va + cell.start, section_va + cell.end
        if hi <= lo:
            continue
        while cursor > 0 and ranges[cursor - 1][1] > lo:
            cursor -= 1
        while cursor < ranges_len and ranges[cursor][1] <= lo:
            cursor += 1
        while cursor < ranges_len and ranges[cursor][0] < hi:
            start = max(lo, ranges[cursor][0])
            end = min(hi, ranges[cursor][1])
            if covered and start <= covered[-1][1]:
                covered[-1][1] = max(covered[-1][1], end)
            else:
                covered.append([start, end])
            cursor += 1
    return sum(end - start for start, end in covered)


def _snapshot_stats(snap: Any, trusted: Any = None) -> dict[str, Any]:
    from recoverage.reporting import coverage_pct
    from recoverage.server import section_stats

    stats = section_stats(snap)
    if trusted is not None:
        stats["coverage_metric"] = "identified"
        # One merged-range build for every section, not one per section.
        ranges = _verified_ranges(trusted)
        for name, sec in stats["sections"].items():
            verified = _verified_section_bytes(snap.sections[name], trusted, ranges)
            sec["verified_bytes"] = verified
            sec["verified_pct"] = coverage_pct(verified, sec["total_bytes"])
    return stats


def _target_stats(
    root: Path, target: str, trusted: Any = None, sha256: str | None = None
) -> dict[str, Any]:
    try:
        snap = (
            _target_snapshot(root, target, sha256)
            if trusted is None
            else _trusted_snapshot(root, target, trusted)
        )
        return _snapshot_stats(snap, trusted)
    except CoverageTomlError as exc:
        from recoverage.documents import relative_text

        reason = relative_text(str(exc), root)
        raise OpsError(
            f"cannot read coverage statistics for target {target}: {reason}",
            code=ENGINE_ERROR,
        ) from exc


# ── Ops ────────────────────────────────────────────────────────────


def coverage_plan(config: WorkerConfig, request: PlanRequest) -> Mapping[str, Any]:
    """List the independently discovered staged coverage inputs, including absences."""
    from rebrew.config import inventory_path_for, load_config
    from rebrew.coverage.input_contract import (
        CoverageInputError,
        confined_snapshot_config,
        plan_coverage_readset,
    )
    from rebrew.source.discovery import iter_headers, iter_sources, scan_files

    if (
        not request.files
        or not request.rebrew_target
        or not (request.binary_key or request.binary_url)
    ):
        raise _invalid("coverage plan requires a retained snapshot")
    root = project_root(config, request.project_dir)
    # Resolved once: ``project_root`` already returned a resolved root, and
    # the per-path ``resolve()`` below is the slow arm only for paths that
    # are not lexically under it (a scanned source always is: ``scan_files``
    # never follows a symlink, so its result is joined under the cfg dir,
    # and ``confined_snapshot_config`` resolved every cfg dir against root).
    resolved_root = root.resolve()

    def relative(path: Path | None) -> str:
        if path is None or path == Path():
            return ""
        try:
            return path.relative_to(resolved_root).as_posix()
        except ValueError:
            pass
        try:
            return path.resolve().relative_to(resolved_root).as_posix()
        except ValueError:
            raise CoverageInputError("coverage config escapes snapshot") from None

    try:
        cfg = load_config(root, target=_target_name(request.rebrew_target))
        confined_snapshot_config(cfg, root)
        config_view = {
            "target": cfg.target_name,
            "binary": relative(cfg.target_binary),
            "reversed_dir": relative(cfg.reversed_dir),
            "shared_dir": relative(cfg.shared_dir),
            "inventory": relative(inventory_path_for(cfg.reversed_dir, cfg)),
            "metadata_dir": relative(cfg.metadata_dir),
            "compiler_includes": relative(cfg.compiler_includes),
            "compiler_libs": relative(cfg.compiler_libs),
            "raw_link": relative(cfg.raw_link),
            "source_ext": cfg.source_ext,
            "module": cfg.module,
            "arch": cfg.arch,
            "binary_format": cfg.binary_format,
            "compiler_profile": cfg.compiler_profile,
            "cflags": cfg.cflags,
            "base_cflags": cfg.base_cflags,
            "defines": cfg.defines,
            "external_libs": cfg.external_libs,
            "crt_sources": cfg.crt_sources,
        }
        # One walk serves both filters: rebrew's discovery documents
        # scan_files()+scanned= as the two-filters-one-walk reuse, and
        # iter_sources/iter_headers each re-walked reversed_dir (and
        # shared_dir) without it — four tree walks for two lists.
        scanned = scan_files(cfg.reversed_dir)
        shared_scanned = (
            scanned
            if cfg.shared_dir is None or Path(cfg.shared_dir) == Path(cfg.reversed_dir)
            else scan_files(cfg.shared_dir)
            if Path(cfg.shared_dir).is_dir()
            else None
        )
        sources = {
            relative(path)
            for path in iter_sources(
                cfg.reversed_dir, cfg, scanned=scanned, shared_scanned=shared_scanned
            )
        }
        sources.update(
            relative(path)
            for path in iter_headers(
                cfg.reversed_dir, cfg, scanned=scanned, shared_scanned=shared_scanned
            )
        )
        return {
            "readset": plan_coverage_readset(root, _target_name(request.rebrew_target)),
            # ``surrogateescape`` on the way out is the inverse of the
            # ``os.fsdecode`` a scanned name arrived by: a source file whose
            # name holds a byte outside UTF-8 (legal on ext4) sorts by that
            # byte instead of raising ``UnicodeEncodeError`` out of the
            # strict encode and taking the whole plan down.  Valid UTF-8
            # sorts byte-identically either way.
            "source_paths": sorted(
                sources, key=lambda path: path.encode("utf-8", "surrogateescape")
            ),
            "config": config_view,
        }
    except CoverageInputError as exc:
        raise _invalid(str(exc)) from exc


def coverage_gate(
    config: WorkerConfig, request: GateRequest, trusted: Any = None
) -> Mapping[str, Any]:
    """Compare one target's sections with ``min_coverage``."""
    # A Decimal NaN makes the chained comparison raise ``InvalidOperation``
    # instead of answering False; ``is_finite`` keeps every non-finite
    # spelling (float or Decimal) on the same refusal.
    if (
        isinstance(request.min_coverage, Decimal) and not request.min_coverage.is_finite()
    ) or not 0.0 <= request.min_coverage <= 100.0:
        raise _invalid("min_coverage must be between 0 and 100")
    metric = request.metric or "identified"
    if metric not in ("identified", "verified"):
        raise _invalid("metric must be identified or verified")
    if metric == "verified" and trusted is None:
        raise ConflictError(
            "verified coverage requires retained evidence",
        )
    root = project_root(config, request.project_dir)
    target = _target_name(request.rebrew_target) or _resolve_target(root, request.sha256)
    stats = _target_stats(root, target, trusted, request.sha256)
    # A wire ``Decimal`` threshold reaches ``gate`` unchanged and is
    # compared exactly there; the reply keeps the deciding value exact
    # (``dispatch`` spells a ``Decimal`` with its own digits, as
    # ``_request_wire_bytes`` does for a request) rather than through
    # ``float``, which collapsed ``57.500000000000000001`` to ``57.5`` in
    # the echo -- a reader recomputing the verdict from the echoed
    # threshold then reached the opposite verdict from the one decided.
    outcome = reporting.gate(
        [(target, stats)],
        min_coverage=request.min_coverage,
        section=request.section or None,
        covered_key="verified_bytes" if metric == "verified" else "covered_bytes",
        zero_is_untracked=metric != "verified",
    )
    reply = outcome.document()
    reply["metric"] = metric
    if trusted is not None:
        for result in reply["results"]:
            section = stats["sections"][result["section"]]
            result["verified_bytes"] = section["verified_bytes"]
            result["verified_pct"] = section["verified_pct"]
            if metric == "verified":
                result["coverage_pct"] = section["verified_pct"]
    if outcome.reason is not None:
        reply["reason"] = outcome.reason
    return reply


def coverage_map(
    config: WorkerConfig, request: MapRequest, trusted: Any = None
) -> Mapping[str, Any]:
    """Return the dashboard's section cells and their canonical statistics."""
    from recoverage.server import bucket_row, cell_json, section_wire_row

    root = project_root(config, request.project_dir)
    target = _target_name(request.rebrew_target) or _resolve_target(root, request.sha256)
    snap = (
        _target_snapshot(root, target, request.sha256)
        if trusted is None
        else _trusted_snapshot(root, target, trusted)
    )
    return {
        "target": target,
        "sections": {
            name: {
                **section_wire_row(target, name, sec),
                "cells": [cell_json(cell) for cell in sec.cells],
            }
            for name, sec in snap.sections.items()
        },
        "section_cell_stats": {
            name: bucket_row(sec) for name, sec in snap.sections.items() if sec.cells
        },
        "stats": _snapshot_stats(snap, trusted),
    }


def coverage_export(
    config: WorkerConfig, request: ExportRequest, trusted: Any = None
) -> Mapping[str, Any]:
    """Render one target as JSON, CSV, Markdown or a ``decomp.dev`` report."""
    if request.format not in (*reporting.EXPORT_FORMATS, "decomp.dev"):
        wanted = ", ".join((*reporting.EXPORT_FORMATS, "decomp.dev"))
        raise _invalid(f"format must be one of {wanted}, got {request.format!r}")
    root = project_root(config, request.project_dir)
    target = _target_name(request.rebrew_target) or _resolve_target(root, request.sha256)
    if request.format == "decomp.dev":
        from rebrew.config import load_config
        from rebrew.coverage.report import decomp_dev_report

        # The document rebrew writes for `rebrew coverage report --decomp-dev`,
        # built in memory: the same bytes, no file written and read back.
        # The retained arm staged and hashed this binary already; the live arm
        # re-verifies it here, since no snapshot load follows to carry the check.
        if trusted is None:
            _check_binary_sha256(root, target, request.sha256)
        report, _summary = decomp_dev_report(load_config(root, target=target), trusted=trusted)
        body = json.dumps(report, indent=2)
        return {"format": request.format, "content_type": "application/json", "body": body}
    stats = _target_stats(root, target, trusted, request.sha256)
    return {
        "format": request.format,
        "content_type": reporting.CONTENT_TYPES[request.format],
        "body": reporting.render_export(request.format, [{"target": target, **stats}]),
    }


@dataclass(frozen=True)
class Op:
    """One wire op: its request type and the function that answers it."""

    request: type
    #: ``run(config, request)``; a scoring op also takes the verified evidence third.
    run: Callable[..., Mapping[str, Any]]


#: Every op of the backend's recoverage contract, by wire name.
OPS: dict[str, Op] = {
    "recoverage.coverage_plan": Op(PlanRequest, coverage_plan),
    "recoverage.coverage_gate": Op(GateRequest, coverage_gate),
    "recoverage.coverage_map": Op(MapRequest, coverage_map),
    "recoverage.coverage_export": Op(ExportRequest, coverage_export),
}


def _answer(config: WorkerConfig, name: str, body: bytes) -> Mapping[str, Any]:
    op = OPS.get(name)
    if op is None:
        raise NotFoundError(f"unknown op: {name}", code=UNKNOWN_OP)
    if len(body) > MAX_REQUEST_BYTES:
        raise OpsError(
            f"request exceeds {MAX_REQUEST_BYTES} bytes", code=INVALID_REQUEST, status=413
        )
    try:
        if json_depth_exceeds(body):
            raise _invalid("request is not JSON")
        # Fractions parse as exact Decimals: ``parse_float`` is the one
        # place the digits a backend sent can still be preserved, instead
        # of collapsing ``57.500000000000000001`` to the nearest double
        # ``57.5`` before the gate ever sees it.  Passthrough dicts spell
        # them back to floats in ``_decode``; the threshold keeps its
        # Decimal into the comparison.
        # Decoded as UTF-8 explicitly, never handed to ``json.loads`` as
        # bytes: the bytes overload sniffs a BOM and accepts UTF-16/32,
        # so this boundary read a ``utf-16`` body the dashboard's batch
        # endpoint (``raw.decode("utf-8")``) refuses — one wire, two
        # encodings.  ``UnicodeDecodeError`` joins the refusal below.
        raw = json.loads(
            body.decode("utf-8"), parse_float=Decimal, object_pairs_hook=_unique_object
        )
    except json.JSONDecodeError, UnicodeDecodeError, RecursionError:
        raise _invalid("request is not JSON") from None
    request: Any = parse_request(op.request, raw)
    try:
        snapshot_fields = (
            "files",
            "rebrew_target",
            "binary_key",
            "binary_url",
            "coverage_input",
            "coverage_input_digest",
            "verification_records",
        )
        if any(key in raw for key in snapshot_fields):
            # The backend supplies a complete retained manifest; never use project_dir here.
            if _ON_WINDOWS:
                raise _invalid(_RETAINED_ON_WINDOWS)
            try:
                worker = RebrewWorkerConfig(filestore=config.filestore, workspace=config.workspace)
                files = [
                    RebrewRetainedFile(
                        path=entry.path,
                        digest=entry.digest,
                        size=entry.size,
                        key=entry.key,
                        url=entry.url,
                    )
                    for entry in request.files
                ]
                # Staging also refuses config paths that leave the snapshot
                # (rebrew's confined_snapshot_config), so the root is confined.
                with retained_target_snapshot(
                    worker,
                    files,
                    request.rebrew_target,
                    request.sha256,
                    request.binary_key,
                    request.binary_url,
                ) as root:
                    staged = replace(request, project_dir=str(root))
                    if name == "recoverage.coverage_plan":
                        return op.run(config, staged)
                    required = ("coverage_input", "coverage_input_digest", "verification_records")
                    if any(key not in raw for key in required):
                        raise ConflictError(
                            "retained coverage requires the complete input envelope",
                        )
                    from rebrew.coverage.input_contract import (
                        CoverageInputError,
                        validate_coverage_execution,
                    )
                    from rebrew.workspace.status import TrustedCoverage, TrustedVerification

                    def validate() -> None:
                        validate_coverage_execution(
                            root,
                            request.rebrew_target,
                            request.sha256,
                            request.coverage_input,
                            request.coverage_input_digest,
                            request.verification_records,
                        )

                    try:
                        validate()
                        try:
                            trusted = TrustedCoverage(
                                tuple(
                                    TrustedVerification(
                                        source=row["source"],
                                        va=row["va"],
                                        size=row["size"],
                                        status=row["status"],
                                        match_count=row["match_count"],
                                    )
                                    for row in request.verification_records
                                )
                            )
                        except (KeyError, TypeError, ValueError) as exc:
                            raise _invalid(
                                f"verification_records entry is malformed: {exc}"
                            ) from exc
                        reply = op.run(config, staged, trusted)
                        validate()
                    except CoverageInputError as exc:
                        raise ConflictError(str(exc)) from exc
                    else:
                        return reply
            except RebrewOpsError as exc:
                raise OpsError(str(exc), code=exc.code, status=exc.status) from exc
        with worker_address_comments():
            return op.run(config, request)
    except OpsError:
        raise
    except WorkerAddressCommentPatternError as exc:
        raise _invalid(str(exc)) from exc
    except typer.Exit as exc:
        raise OpsError(
            f"recoverage refused {name} (exit {exc.exit_code})", code=ENGINE_ERROR
        ) from exc
    except Exception as exc:  # the engine is a trust boundary: answer a fixed detail
        raise OpsError(f"{name} failed; the worker log has the cause") from exc


def _request_wire_bytes(request: Mapping[str, Any]) -> bytes:
    """*request* as wire JSON, every ``Decimal`` spelled with its own digits.

    ``json.dumps`` cannot spell a ``Decimal`` and raising ``TypeError``
    out of :func:`dispatch_json` broke its dict-in/dict-out contract for
    the one caller shape that carries an exact threshold in-process.
    Spelling it through ``float`` instead would decide the gate on the
    nearest double — ``Decimal("57.500000000000000001")`` collapsing to
    ``57.5`` is the mis-decision the wire parse exists to prevent — so
    a finite ``Decimal`` is written by hand with its exact decimal
    digits, the spelling :func:`_answer`'s ``parse_float=Decimal``
    reads straight back, and a non-finite one is refused here rather
    than written as a ``NaN``/``Infinity`` token. A request carrying
    no ``Decimal`` keeps ``json.dumps``' spelling byte for byte
    (``allow_nan=False`` now, so a ``nan``/``inf`` float refuses here
    instead of riding the wire as a token :func:`_decode` then has
    to refuse). Keys must be strings, as JSON requires; anything
    else is a ``TypeError`` the caller answers as a refusal.
    """
    # One walk, not two.  The plain request -- every request the wire
    # transports produce, which is json.loads output and so carries
    # floats, never Decimals -- is spelled by json.dumps in its own
    # single C pass; the Decimal probe used to walk the whole tree in
    # Python first to learn that, and a Decimal-carrying request then
    # paid a second full walk in the hand encoder.  Try the C encoder
    # first and only fall back to the hand encoder when it refuses a
    # Decimal, so each shape pays exactly one walk.  The fallback's
    # refusals are the same ones the C pass raises (a non-finite float,
    # an unserializable value, a non-string key): the hand encoder
    # raises TypeError for a non-string key and ValueError for a
    # non-finite float through json.dumps, and _invalid for a
    # non-finite Decimal, so the caller answers every one as the same
    # refusal either way.
    try:
        return json.dumps(request, allow_nan=False).encode("utf-8")
    except TypeError:
        return encode_wire_value(request).encode("ascii")


# A ``Decimal`` spelled in fixed point costs one output digit per unit
# of exponent: ``1e-999999`` is a twelve-byte request value whose ``f``
# spelling is a million characters, and ``1e999999`` asks the formatter
# for a billion.  Past this many spelled digits the same exact value
# spells in exponent form instead (``1E-999999``), which a JSON reader
# -- stdlib and peer alike -- reads back as the identical number.
_WIRE_DECIMAL_FIXED_MAX_DIGITS = 512


def encode_wire_value(value: Any) -> str:
    """One JSON value as wire text, a ``Decimal`` with its exact digits."""
    if type(value) is Decimal:
        if not value.is_finite():
            raise _invalid("request value must be a number")
        _sign, digits, exponent = value.as_tuple()
        if len(digits) + abs(exponent) > _WIRE_DECIMAL_FIXED_MAX_DIGITS:
            return format(value, "e")
        return format(value, "f")
    if type(value) is dict:
        parts = []
        for key, item in value.items():
            # json.dumps spells an int/float/bool/None key, so only a
            # key it cannot spell at all is the TypeError below; the
            # Decimal-carrying request most often reaches here through
            # the fallback above, where an int key the C pass accepted
            # must keep that spelling rather than become a refusal.
            if type(key) is str:
                spelled_key = json.dumps(key)
            elif key is True:
                spelled_key = '"true"'
            elif key is False:
                spelled_key = '"false"'
            elif key is None:
                spelled_key = '"null"'
            elif type(key) is int:
                spelled_key = json.dumps(str(key))
            elif type(key) is float:
                # stdlib quotes float keys (``2.5`` -> ``"2.5"``); the bare
                # number is not JSON and no peer parser reads it. ``bool``
                # is checked first because ``bool`` subclasses ``int``.
                spelled_key = json.dumps(str(key), allow_nan=False)
            else:
                raise TypeError(f"keys must be str, not {type(key).__name__}")
            parts.append(spelled_key + ": " + encode_wire_value(item))
        return "{" + ", ".join(parts) + "}"
    if type(value) is list or type(value) is tuple:
        # ``tuple`` spells as a JSON array in stdlib; spelled bare it erased
        # the whole value, spelled here it keeps the Decimal digits.
        return "[" + ", ".join(encode_wire_value(item) for item in value) + "]"
    return json.dumps(value, allow_nan=False)


def dispatch_json(config: WorkerConfig, name: str, request: Mapping[str, Any]) -> tuple[int, Any]:
    """Answer one call from a dict: ``(200, reply)`` or ``(status, refusal)``.

    Convenience over :func:`dispatch` for in-process callers; the reply and
    refusal are parsed JSON values rather than wire bytes. A request
    that cannot be spelled as wire JSON — an unserializable value, a
    non-finite ``Decimal``/float, a non-string key — is the same
    ``400`` refusal :func:`dispatch` answers for a malformed body,
    never an exception out of the encoder.
    """
    try:
        wire = _request_wire_bytes(request)
    except OpsError as exc:
        return exc.status, {
            "error": exc.code,
            "code": exc.code,
            "detail": exc.detail,
            "status": exc.status,
        }
    except TypeError, ValueError, RecursionError:
        return 400, {
            "error": INVALID_REQUEST,
            "code": INVALID_REQUEST,
            "detail": "request is not JSON serializable",
            "status": 400,
        }
    status, body = dispatch(config, name, wire)
    try:
        return status, json.loads(body)
    except ValueError:
        return status, body


#: Logger state the ops log handler displaced, restored on detach. One
#: cell keyed by purpose (mirroring the signal-restore cells beside it):
#: attach records ``(propagate, level)`` of the ``recoverage`` logger
#: before it overrides either, detach puts them back, and a repeated
#: detach finds the cell empty and does nothing. Module-lifetime, so a
#: process that attaches and dies never grows it.
_OPS_LOG_PRIOR: dict[str, tuple[bool, int]] = {}


def _attach_ops_log_handler() -> tuple[logging.Logger, logging.Handler]:
    """Route ``recoverage`` logs to stderr, stamped with the transport ids.

    The ops group's ``_ops_logging`` callback routes the root logger through
    ``logging_setup.configure_root_logging`` (via ``cli._configure_logging``)
    for ``serve``, over ``recoverage.logging_setup`` (StructuredFormatter renders
    ``log_fields``, ClockStampedFilter stamps from ``clock``), but that
    formatter reads the request id from the dashboard's thread-local,
    which no ops thread ever stamps: every recoverage dispatch line
    rendered ``rid=-`` with no trace_id, so neither the span nor the
    ``/metrics`` series could be joined to the line that explains them.
    For ``call`` (and an in-process ``serve_command``, where the callback
    never ran) the lines fell back to ``logging.lastResort``: WARNING+
    only, bare, no fields. This handler owns ``recoverage`` (and its
    children) only -- ``log_fields`` rendered, rebrew's stamped request id
    and the live trace id prefixed, propagation stopped so the root
    handler does not print the line a second time. Stderr: ``call``'s
    stdout is the reply channel, ``serve``'s is the banner. Returns the
    logger and handler so ``serve`` can detach them on shutdown; a second
    attach replaces the first (same name, dropped first) rather than
    stacking duplicates.

    Re-execution safety: attach records the logger state it displaces
    (``propagate`` and ``level``) in ``_OPS_LOG_PRIOR`` and detach
    (:func:`_detach_ops_log_handler`) puts it back, so a second
    ``ops serve``/``ops call`` in one process -- an embedding caller, a
    test runner -- converges on the state one run leaves rather than
    stranding ``propagate=False`` (every later ``recoverage`` line then
    bypasses the root handler the host configured, silently) and a
    stuck ``INFO`` level. A re-attach while attached first restores
    the recorded prior state, so the baseline it records is the host's,
    never this module's own first-attach values.
    """
    from rebrew import ops as rebrew_ops
    from rebrew import telemetry

    from recoverage.logging_setup import LOG_DATEFMT as _LOG_DATEFMT
    from recoverage.logging_setup import LOG_FORMAT as _LOG_FORMAT
    from recoverage.logging_setup import ClockStampedFilter as _ClockStampedFilter
    from recoverage.logging_setup import StderrHandler as _OpsStderrHandler
    from recoverage.logging_setup import StructuredFormatter as _StructuredFormatter

    _rebrew_request_id = rebrew_ops.request_id

    class _OpsLogFormatter(_StructuredFormatter):
        """LOG_FORMAT plus log_fields, prefixed with the transport's ids.

        ``rid=-`` when no rebrew request is in flight on this thread
        (shutdown cleanup, startup), exactly as the dashboard renders.
        """

        @override
        def format(self, record: logging.LogRecord) -> str:
            req_id = _rebrew_request_id()
            if req_id != "-":
                record.request_id = req_id
            line = super().format(record)
            if req_id == "-":
                return line
            tr_id = telemetry.current_trace_id()
            return f"{req_id} {tr_id} {line}" if tr_id != "-" else f"{req_id} {line}"

    log: logging.Logger = logging.getLogger("recoverage")
    # A re-attach while attached (second ops call/serve in one process
    # without an intervening detach) restores the recorded host state
    # first, so stacking no longer strands twice: the prior-state cell
    # below then records the host's values, not our own first attach's.
    prior = _OPS_LOG_PRIOR.pop("recovery", None)
    if prior is not None:
        for existing in list(log.handlers):
            if existing.get_name() == "recoverage-ops":
                log.removeHandler(existing)
        log.propagate, log.level = prior
    handler = _OpsStderrHandler()
    handler.set_name("recoverage-ops")
    handler.setFormatter(
        _OpsLogFormatter(_LOG_FORMAT, datefmt=_LOG_DATEFMT, defaults={"request_id": "-"})
    )
    handler.addFilter(_ClockStampedFilter())
    # ``RECOVERAGE_LOG_LEVEL`` is the one level every command resolves
    # (``config.log_level``, validated by ``cli._ops_logging`` for
    # ``ops serve`` and by ``_resolve_serve_config`` for the dashboard):
    # ``ops call`` runs in the same deployment units, so reading it here
    # keeps its lines at the level the operator set instead of silently
    # pinning INFO, and an unparsable value is refused at startup with
    # the same exit the dashboard commands give it rather than run at a
    # level nobody chose.  The caller has already refused it (stderr for
    # ``call``, which never carries the JSON reply), so raising here
    # changes nothing about the wire shape.
    level = _config.log_level()
    handler.setLevel(level)
    for existing in list(log.handlers):
        if existing.get_name() == "recoverage-ops":
            log.removeHandler(existing)
    _OPS_LOG_PRIOR["recovery"] = (log.propagate, log.level)
    if log.level == logging.NOTSET:
        log.setLevel(level)
    log.addHandler(handler)
    log.propagate = False
    return log, handler


def _detach_ops_log_handler(log: logging.Logger, handler: logging.Handler) -> None:
    """Undo :func:`_attach_ops_log_handler`, restoring the host's logger state.

    Removing the handler alone is not the undo: attach also set
    ``propagate=False`` and raised the level to at least INFO, and
    leaving either behind strands the process -- every later
    ``recoverage`` line bypasses the root handler a dashboard ``serve``
    or an embedding host configured (``propagate=False`` is permanent
    until someone resets it), and the level stays pinned after the run
    that needed it ends. Restore is identity-guarded like the signal
    restores beside it: it runs only while the installed handler is
    still the one this attach installed, so a repeated detach, or a
    detach after a successor attach replaced it, is a no-op rather
    than peeling the successor's state. The handler is closed after
    removal (``_StderrHandler.close`` never closes the shared stream).
    """
    installed = next((h for h in log.handlers if h.get_name() == "recoverage-ops"), None)
    if installed is not handler:
        log.removeHandler(handler)
        return
    log.removeHandler(handler)
    prior = _OPS_LOG_PRIOR.pop("recovery", None)
    if prior is not None:
        log.propagate, log.level = prior
    handler.close()


def _op_duration_ms(started: float) -> float | None:
    """Elapsed ms for a log line's fields, or None on a broken clock.

    Every arm of ``dispatch`` reads its duration here; a NaN/inf/negative
    read would put a non-JSON token in the structured fields
    (``server.request_log_fields`` / ``regen_log_fields``
    both omit it via ``finite_duration``). Filtering here keeps the
    refusal pivotable by duration exactly like ``ops_ok`` without
    filing a broken read as a measured time.
    """
    from recoverage import clock as _clock
    from recoverage.metrics import finite_duration

    # ``monotonic() - started`` itself overflows when a patched clock
    # hands back an int past float range beside a float start
    # (``10**400 - 0.0`` raises before ``finite_duration`` can refuse
    # it) -- the success arm below reads through this helper, so the
    # subtraction is guarded here, once, like ``api._clock_span``.
    try:
        span_s = _clock.monotonic() - started
    except OverflowError, TypeError, ValueError:
        return None
    elapsed_ms = finite_duration(span_s * 1000.0)
    return round(elapsed_ms, 1) if elapsed_ms is not None else None


def dispatch(config: WorkerConfig, name: str, body: bytes) -> tuple[int, bytes]:
    """Answer one call: ``(200, reply)`` or ``(status, refusal)``.

    A refusal detail is one line of at most :data:`DETAIL_MAX_CHARS`, and a path
    under the workspace (a retained snapshot's scratch copy) is written relative
    to it.
    """
    from recoverage import clock as _clock

    started = _clock.monotonic()
    try:
        answer = _answer(config, name, body)
        try:
            reply = json.dumps(answer, allow_nan=False).encode("utf-8")
        except TypeError:
            # A reply carrying an exact ``Decimal`` (the gate's deciding
            # threshold) -- ``json.dumps`` refuses it, and spelling it
            # through ``float`` here would echo a different threshold
            # than the one decided.  ``encode_wire_value`` writes its
            # exact digits as a JSON number, the mirror of the request
            # spelling; a non-finite float leaf still raises
            # ``ValueError`` there and is refused below as before.
            reply = encode_wire_value(answer).encode("ascii")
    except OpsError as exc:
        from recoverage.documents import relative_text

        detail = str(exc)
        if config.workspace is not None:
            detail = relative_text(detail, config.workspace)
        detail = _bounded(detail)
        # The log keeps the unscrubbed detail: the operator owns those paths.
        # Every 5xx is logged here: an engine failure with its traceback (the
        # wire detail is fixed), any other with its detail (an unreadable
        # document, a stored object rebrew cannot serve), which is all the
        # operator would otherwise have. A 4xx is the caller's diagnosis.
        if exc.status >= 500 and exc.__cause__ is not None:
            _log.error(
                "%s failed",
                name,
                exc_info=exc.__cause__,
                extra=metrics.log_fields(
                    event="ops_failed",
                    op=name,
                    code=exc.code,
                    status=exc.status,
                    duration_ms=_op_duration_ms(started),
                ),
            )
        elif exc.status >= 500:
            _log.error(
                "%s refused (%d): %s",
                name,
                exc.status,
                _log_safe(str(exc)),
                extra=metrics.log_fields(
                    event="ops_refused",
                    op=name,
                    code=exc.code,
                    status=exc.status,
                    duration_ms=_op_duration_ms(started),
                ),
            )
        location = exc.location if isinstance(exc, SourceRefusedError) else None
        return exc.status, error_body(exc.code, detail, exc.status, location=location)
    except (TypeError, ValueError) as exc:
        # One handler, two faults with different owners: a ValueError/
        # TypeError out of _answer is an input or data failure the caller
        # can fix (a malformed request value, a document rebrew refused
        # with a bare ValueError), while one out of the reply encoder is
        # this worker's own bug. Labelling both "produced a reply that is
        # not JSON" sent the operator hunting for a reply fault when the
        # request itself was refused. Split on whether an answer exists:
        # before one, the exception is a 400-class refusal naming its
        # cause; after one, it is the invalid-reply 500 as before.
        if "answer" not in locals():
            _log.warning(
                "%s refused invalid input (%s: %s)",
                name,
                type(exc).__name__,
                _log_safe(str(exc)),
                extra=metrics.log_fields(
                    event="ops_invalid_input",
                    op=name,
                    error=f"{type(exc).__name__}: {exc}",
                    status=400,
                    duration_ms=_op_duration_ms(started),
                ),
            )
            return 400, error_body(
                INVALID_REQUEST,
                _bounded(f"{type(exc).__name__}: {exc}"),
                400,
            )
        _log.exception(
            "%s produced a reply that is not JSON",
            name,
            extra=metrics.log_fields(
                event="ops_invalid_reply",
                op=name,
                status=500,
                duration_ms=_op_duration_ms(started),
            ),
        )
        return 500, error_body(ENGINE_ERROR, f"{name} produced a reply that is not JSON", 500)
    if len(reply) > MAX_REPLY_BYTES:
        _log.error(
            "%s produced a reply exceeding %d bytes",
            name,
            MAX_REPLY_BYTES,
            extra=metrics.log_fields(
                event="ops_reply_too_large",
                op=name,
                status=500,
                duration_ms=_op_duration_ms(started),
                reply_bytes=len(reply),
            ),
        )
        return 500, error_body(ENGINE_ERROR, f"reply exceeds {MAX_REPLY_BYTES} bytes", 500)
    # The success arm's one line: an operator answering "did this op run, how
    # long did it take, how big was the reply" from stderr alone had no
    # signal at all -- every refusal logged, every success was silent, so a
    # healthy ``ops call`` run was indistinguishable from a hung one until
    # stdout flushed.  ``ops serve`` gets the twin line from rebrew's
    # ``OpsHandler.log_request``; this is its ``call`` counterpart, on the
    # same attached handler the refusal lines use.
    # Same finite-duration refusal as the arms above: a broken monotonic
    # read (NaN/inf from a patched seam, or a backwards step) rendered
    # "nanms"/"-1.0ms" in prose and a non-JSON NaN in the structured
    # fields here, where every refusal arm omits the duration. Omit it
    # in both places; the line still names the op and reply size.
    elapsed_ms = _op_duration_ms(started)
    _log.info(
        ("%s ok (200) (%d bytes)" if elapsed_ms is None else "%s ok (200) in %.1fms (%d bytes)"),
        name,
        *(() if elapsed_ms is None else (elapsed_ms,)),
        len(reply),
        extra=metrics.log_fields(
            event="ops_ok",
            op=name,
            status=200,
            duration_ms=elapsed_ms,
            reply_bytes=len(reply),
        ),
    )
    return 200, reply


# ── CLI ────────────────────────────────────────────────────────────

app = typer.Typer(
    help="Answer the relumea backend's recoverage ops over stdin/stdout.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  recoverage ops call recoverage.coverage_gate\n\n"
        "  recoverage ops call recoverage.coverage_export --workspace /srv/relumea\n\n"
        "Backend setup: the Go tree's docs/DISPATCH.md."
    ),
)


@app.callback()
def _ops_callback() -> None:
    """Reset the JSON-output choice a mounted ``-o json`` run stored.

    Standalone ``ops.app`` invocations (this module's own Typer, as the
    serve tests drive it) have no parent callback to reset
    ``_ops_json_output``: without this, a ``-o json`` mounted run earlier
    in the same process would envelope a standalone text refusal. When
    mounted under ``recoverage``, ``cli``'s ``add_typer(callback=...)``
    replaces this callback with its logging one; the parent callback has
    already stored the invocation's choice by then, and this reset never
    runs -- the mounted envelope above is the proof.
    """
    set_ops_json_output(False)


_WORKSPACE_HELP = "Directory every request project_dir must resolve inside"


@app.command("call")
def call_command(
    op: str = typer.Argument(..., help="Wire op name, such as recoverage.coverage_gate"),
    workspace: Path | None = typer.Option(
        None, "--workspace", envvar="RECOVERAGE_OPS_WORKSPACE", help=_WORKSPACE_HELP
    ),
    filestore: Path | None = typer.Option(
        None, "--filestore", envvar="RECOVERAGE_OPS_FILESTORE", help="Retained object store"
    ),
) -> None:
    """Answer one op: the JSON request on stdin, the reply on stdout.

    Writes the JSON request body from stdin; when stdin is a terminal,
    refuses with exit 2 instead of waiting for input. A refusal prints
    {"error","code","detail","status"} on stdout and exits 2. A startup
    refusal before any reply (a bad workspace, a misspelled
    ``RECOVERAGE_*`` name) prints prose to stderr, or the cli error
    envelope under a global ``-o json``/``--json``; stdout stays the
    reply channel alone either way.
    """
    if sys.stdin.isatty():
        _refuse("request must be piped on stdin, not typed")
    # Same fail-fast the dashboard commands and ``ops serve`` apply: a
    # misspelled RECOVERAGE_* name (above all a padded or padded-over
    # RECOVERAGE_SNAPSHOTS naming the wrong export set) must not read as
    # "environment applied" while this worker serves live projects.  The
    # refusal goes to stderr and never carries the JSON reply envelope:
    # stdout is this op's reply channel, and the backend would read a
    # startup refusal as a malformed reply. Under a global ``-o json``
    # the stderr line is the cli error envelope instead of prose; stdout
    # stays the reply channel alone either way.
    try:
        _config.check_unknown_vars()
        _config.check_snapshot_override()
        # The attached handler reads the level, so an unparsable
        # ``RECOVERAGE_LOG_LEVEL`` refuses here at startup -- same stderr,
        # same exit as the checks above -- rather than escaping
        # ``_attach_ops_log_handler`` as an uncaught ``ConfigError``.
        _config.log_level()
    except _config.ConfigError as exc:
        _refuse(str(exc))
    config = WorkerConfig(
        workspace=_existing_dir(workspace, "RECOVERAGE_OPS_WORKSPACE", "--workspace"),
        filestore=_existing_dir(filestore, "RECOVERAGE_OPS_FILESTORE", "--filestore"),
    )
    body = sys.stdin.buffer.read(MAX_REQUEST_BYTES + 1)
    # The worker's own ERROR refusal (a 500 the reply envelope already
    # names) is the line an operator greps stderr for; without a handler
    # it reaches only `logging.lastResort` (WARNING+, bare, no stamp, no
    # fields). Route "recoverage" through the same correlated formatter
    # `serve_command` installs, on stderr, so the line carries the
    # dispatch's structured fields. stdout stays the reply channel alone.
    _attach_ops_log_handler()
    status, reply = dispatch(config, op, body)
    sys.stdout.buffer.write(reply + b"\n")
    sys.stdout.flush()
    if status != 200:
        raise typer.Exit(EXIT_ERROR)


#: Environment variable holding the bearer token ``serve`` requires.
TOKEN_ENV = "RECOVERAGE_OPS_TOKEN"  # noqa: S105  # a variable name, not a credential

PORT_ENV = "RECOVERAGE_OPS_PORT"
HOST_ENV = "RECOVERAGE_OPS_HOST"

#: Shortest accepted bearer token, the length rebrew's server requires; the
#: dashboard token takes the same floor (``config.MIN_TOKEN_BYTES``).
MIN_TOKEN_BYTES = _config.MIN_TOKEN_BYTES

#: ``service.name`` resource attribute of the spans ``serve`` exports.
OTEL_SERVICE_NAME = "relumea-recoverage"

#: Seconds ``serve`` waits, once stopped, for the calls in flight to answer.
DRAIN_TIMEOUT_SECONDS = 30.0

#: Calls answered at once; the next is refused 503 with Retry-After.  A map call peaks near 115 MiB.
DEFAULT_CONCURRENCY = 2

#: Upper bound on simultaneous calls, so a typo reads as a refusal rather
#: than a worker that admits thousands of 115 MiB calls at once.
MAX_CONCURRENCY = 64


def _install_stop_handler(signum: int, on_stop: Callable[[], None]) -> Callable[[], None]:
    """Install ``on_stop`` for ``signum``; return an out-of-order-safe restore.

    Each arm carries the disposition it displaced on a per-signum cell,
    mirroring ``cli._stop_on_sigterm``: an identity-only restore leaves a
    dead handler live again when two serves in one process exit out of
    order (the inner restore lands on the outer arm, pointing the signal
    at a closed server). Splicing this install out of a successor's chain
    makes either exit order end at the disposition before the first
    install, and a repeated restore a no-op.
    """
    import signal

    cell: list[Any] = [signal.getsignal(signum)]

    def _handler(_signum: int, _frame: object) -> None:
        on_stop()

    arm: Any = _handler
    arm._recovery_displaced = cell
    arm._recoverage_displaced = cell
    signal.signal(signum, arm)

    def restore() -> None:
        live = signal.getsignal(signum)
        if live is arm:
            signal.signal(signum, cell[0])
            return
        node: Any = live
        seen: set[int] = set()
        while callable(node) and id(node) not in seen:
            seen.add(id(node))
            link = getattr(node, "_recovery_displaced", None)
            if link is None:
                link = getattr(node, "_recoverage_displaced", None)
            if link is None:
                break
            if link[0] is arm:
                link[0] = cell[0]
                break
            node = link[0]

    return restore


def _ops_server_type(host: str = "127.0.0.1") -> type[Any]:
    """rebrew's OpsServer class for *host*'s address family, without reverse DNS.

    ``HTTPServer.server_bind`` fills ``server_name`` from ``socket.getfqdn``
    of the bind address, which nothing here reads; on a host whose resolver
    never answers (macOS runners, via mDNS) serve hung there before its
    banner.

    The family is ``devserver.listen_family``'s, the one definition the
    dashboard listener also takes: ``HTTPServer`` is AF_INET-only, so an
    IPv6 bind ``validate_bind`` accepts (``::1``, ``::``) died in
    ``socket.bind()`` as ``gaierror`` while the dashboard's own serve
    bound it.  A hostname resolving IPv6-only takes the IPv6 class too,
    which a literal-only sniff would miss.  Not ``@cache``d: the class is
    a function of the host, and caching the default's class would pin the
    first bind's family for every later call in the process.
    """
    import socket

    from rebrew import ops as rebrew_ops

    from recoverage.devserver import listen_family

    class _OpsServer(rebrew_ops.OpsServer):
        @override
        def server_bind(self) -> None:
            # Same wildcard rule as the dashboard's IPv6 listener
            # (``devserver._ThreadingWSGIServer6``): pin ``IPV6_V6ONLY``
            # off where the platform exposes it, so ``::`` means one
            # thing on Linux, macOS and Windows instead of the host's
            # default (V6ONLY on BSD-derived kernels, off on Linux).
            if self.address_family == socket.AF_INET6:
                v6only = getattr(socket, "IPV6_V6ONLY", None)
                if v6only is not None:
                    try:
                        self.socket.setsockopt(socket.IPPROTO_IPV6, v6only, 0)
                    except OSError as exc:
                        # Same rule as the dashboard listener
                        # (``devserver._ThreadingWSGIServer6``): a failed
                        # pin must not be silent, or ``::`` binds with the
                        # kernel default unannounced.
                        _log.warning(
                            "could not set IPV6_V6ONLY=0 on the ops IPv6 listener (%s: %s); "
                            "the bind proceeds with the kernel default",
                            type(exc).__name__,
                            _log_safe(str(exc.strerror or exc)),
                            extra=metrics.log_fields(
                                event="ipv6_v6only_failed",
                                error=f"{type(exc).__name__}: {exc}",
                            ),
                        )
            socketserver.TCPServer.server_bind(self)
            host_bound, self.server_port = self.server_address[:2]
            self.server_name = str(host_bound)

    if listen_family(host) is socket.AF_INET6:
        _OpsServer.address_family = socket.AF_INET6
    return _OpsServer


@app.command("serve")
def serve_command(
    port: str | None = typer.Option(
        None, "--port", envvar=PORT_ENV, help="TCP port; 0 picks a free one"
    ),
    host: str | None = typer.Option(
        None, "--host", envvar=HOST_ENV, help="Address to bind (loopback by default)"
    ),
    workspace: Path | None = typer.Option(
        None, "--workspace", envvar="RECOVERAGE_OPS_WORKSPACE", help=_WORKSPACE_HELP + " (required)"
    ),
    filestore: Path | None = typer.Option(
        None, "--filestore", envvar="RECOVERAGE_OPS_FILESTORE", help="Retained object store"
    ),
    concurrency: str | None = typer.Option(
        None,
        "--concurrency",
        envvar="RECOVERAGE_OPS_CONCURRENCY",
        help="Calls answered at once; the next is refused 503 with Retry-After",
    ),
    allowed_hosts: str | None = typer.Option(
        None,
        "--allowed-hosts",
        envvar="RECOVERAGE_OPS_ALLOWED_HOSTS",
        help="Comma-separated exact additional HTTP Host authorities, including ports",
    ),
    otlp_endpoint: str | None = typer.Option(
        None,
        "--otlp-endpoint",
        envvar="RECOVERAGE_OTLP_ENDPOINT",
        help="OTLP/HTTP collector base URL for trace export",
    ),
) -> None:
    """Serve POST /<op> over HTTP until interrupted or terminated.

    Every request needs Authorization: Bearer $RECOVERAGE_OPS_TOKEN.  --workspace
    is required: every project path a request names must lie inside it, and the
    retained snapshots a call builds are written under it.  With --otlp-endpoint,
    each POST exports one server span (``POST /<op>``) continuing the caller's
    traceparent to that OTLP/HTTP collector. A startup refusal (a bad port,
    token, host or workspace, a misspelled ``RECOVERAGE_*`` name) exits 2
    writing prose to stderr, or the cli error envelope under a global
    ``-o json``/``--json``.
    """
    import os
    import signal

    from rebrew import ops as rebrew_ops
    from rebrew import telemetry
    from rebrew.errors import ConfigError as RebrewConfigError

    from recoverage import __version__

    # Typer/click's INT coercion accepts Unicode digits and ``1_0`` spellings,
    # so parse the concurrency through the same ASCII floor the dashboard
    # settings use; the flag and env var are one setting.
    parse_ascii_int = _config.parse_ascii_int

    # Misspelled RECOVERAGE_* names are a startup error everywhere else
    # (``_check_env_or_exit``); ``ops serve`` must not silently accept them
    # just because it never went through the dashboard's env check.
    try:
        _config.check_unknown_vars()
        # ``ops call`` checks the snapshot override too (see there): a
        # set-but-empty/padded ``RECOVERAGE_SNAPSHOTS`` here was silently
        # accepted at startup and only surfaced as a per-request failure
        # (or not at all, since an op's explicit project wins).
        _config.check_snapshot_override()
    except _config.ConfigError as exc:
        _refuse(str(exc))

    port = _flag_or_env(PORT_ENV, port)
    if port is None:
        _refuse(f"serve needs --port (or {PORT_ENV})")
    try:
        resolved_port = parse_ascii_int(_config.strip_ascii_whitespace(port))
    except ValueError:
        _refuse(f"--port (or {PORT_ENV}) is not an integer")

    concurrency = _flag_or_env("RECOVERAGE_OPS_CONCURRENCY", concurrency)
    if concurrency is None:
        resolved_concurrency = DEFAULT_CONCURRENCY
    else:
        try:
            resolved_concurrency = parse_ascii_int(_config.strip_ascii_whitespace(concurrency))
        except ValueError:
            _refuse("--concurrency (or RECOVERAGE_OPS_CONCURRENCY) is not an integer")
        if not 1 <= resolved_concurrency <= MAX_CONCURRENCY:
            _refuse(
                f"--concurrency (or RECOVERAGE_OPS_CONCURRENCY) must be "
                f"between 1 and {MAX_CONCURRENCY}"
            )

    # A token that carries surrounding whitespace would never match a
    # stripped bearer header, so refuse it at startup like the dashboard
    # token rather than silently stripping it to a usable value.
    from recoverage.config import ConfigError, validate_bind, validate_token

    # --port/--host are one setting with the dashboard's RECOVERAGE_PORT/
    # RECOVERAGE_BIND: without the same floor an out-of-range port or a
    # host:port/URL spelled as host reaches socket.bind() as a traceback
    # (OverflowError/gaierror) instead of a startup error naming the flag.
    # The port range is config.MIN/MAX_PORT, not a restated 0-65535: a
    # second spelling of the range is a second answer to "what ports are
    # legal" that drifts from config.port()'s.
    # ``host`` is None only when neither the flag nor the environment
    # named an address, so the loopback default applies there and a
    # set-but-empty environment value reaches validate_bind as the
    # malformed empty it is (see ``_flag_or_env``).
    host = _flag_or_env(HOST_ENV, host)
    if host is None:
        host = "127.0.0.1"
    try:
        host = validate_bind(host, "--host")
        if not _config.MIN_PORT <= resolved_port <= _config.MAX_PORT:
            raise ConfigError(
                f"--port: {resolved_port} is not in the range {_config.MIN_PORT}-{_config.MAX_PORT}"
            )
    except ConfigError as exc:
        _refuse(str(exc))

    raw_token = os.environ.get(TOKEN_ENV)
    try:
        token = validate_token(raw_token, TOKEN_ENV, share_link=False) or ""
    except ConfigError as exc:
        _refuse(str(exc))
    # Length in the bytes the environment carried, not code points: an
    # environment value is decoded with surrogateescape, so a token holding
    # a non-UTF-8 byte carries U+DC80..U+DCFF, which a strict UTF-8 encode
    # refuses and turns the length check into a traceback at startup.
    # ``os.fsencode`` is its exact inverse.  Valid UTF-8 text is unchanged.
    if len(os.fsencode(token)) < MIN_TOKEN_BYTES:
        _refuse(f"{TOKEN_ENV} must hold at least {MIN_TOKEN_BYTES} bytes")
    if workspace is None:
        _refuse("serve needs --workspace (or RECOVERAGE_OPS_WORKSPACE)")
    worker = WorkerConfig(
        workspace=_existing_dir(workspace, "RECOVERAGE_OPS_WORKSPACE", "--workspace"),
        filestore=_existing_dir(filestore, "RECOVERAGE_OPS_FILESTORE", "--filestore"),
    )
    # A non-loopback bind exposes the bearer-token ops API to the network over
    # plaintext HTTP (the token rides the wire). The dashboard's serve refuses
    # that without an explicit acknowledgment; ops serve takes the same one,
    # so `--host 0.0.0.0` by accident or by default config cannot silently
    # publish the token endpoint. Loopback membership is the one definition
    # (`server.LOOPBACK_HOSTS`), read by value so an IPv6 loopback spelling
    # (`::1`) is loopback and the unspecified addresses are not.
    from recoverage.server import LOOPBACK_HOSTS

    # Read the acknowledgment eagerly, not only on a non-loopback bind:
    # a malformed ``RECOVERAGE_ALLOW_REMOTE`` was a raw traceback on the
    # remote arm and silently ignored on the loopback arm, where the
    # operator's deployment believed the value was applied.
    try:
        allow_remote = _config.allow_remote()
    except _config.ConfigError as exc:
        _refuse(str(exc))
    if host not in LOOPBACK_HOSTS and not allow_remote:
        _refuse(
            f"--host {host} exposes the token-authenticated ops API to every "
            "reachable host on the network over plaintext HTTP. Set "
            "RECOVERAGE_ALLOW_REMOTE=1 to confirm you want "
            "this, or bind a loopback address (127.0.0.1) instead."
        )

    # ``allowed_hosts``/``otlp_endpoint`` carry a string default, so Typer
    # drops a set-but-empty envvar in favour of that default instead of
    # reaching validation (see ``_flag_or_env``): a unit file spelling
    # ``RECOVERAGE_OPS_ALLOWED_HOSTS=""`` would silently allow-list nothing
    # while believed to name hosts, and ``RECOVERAGE_OTLP_ENDPOINT=""``
    # would leave trace export off while believed configured. Read the
    # environment directly when the flag is absent, exactly as port/host/
    # concurrency already do, so the empty spelling reaches the same
    # refusal the dashboard's list readers give it.
    hosts_raw = _flag_or_env("RECOVERAGE_OPS_ALLOWED_HOSTS", allowed_hosts)
    hosts = frozenset(
        name.casefold()
        for item in (hosts_raw or "").split(",")
        if (name := _config.strip_ascii_whitespace(item))
    )
    if hosts_raw is not None and not hosts:
        _refuse("RECOVERAGE_OPS_ALLOWED_HOSTS: set but empty (unset it, or name at least one host)")
    if any(not _ALLOWED_HOST.fullmatch(item) for item in hosts):
        _refuse("--allowed-hosts must contain exact DNS names and optional ports")

    # Same silent-default the allowed-hosts reader above refuses: an
    # unset flag reads the environment directly (see ``_flag_or_env``),
    # so a set-but-empty ``RECOVERAGE_OTLP_ENDPOINT`` (the unit-file
    # spelling of "not configured") is refused here instead of leaving
    # trace export silently off. Unset stays off, as documented.
    endpoint_raw = _flag_or_env("RECOVERAGE_OTLP_ENDPOINT", otlp_endpoint)
    endpoint = _config.strip_ascii_whitespace(endpoint_raw or "")
    if endpoint_raw is not None and not endpoint:
        _refuse(
            "RECOVERAGE_OTLP_ENDPOINT: set but empty "
            "(unset it to leave trace export off, or give an http(s) URL)"
        )
    try:
        stop_telemetry = (
            telemetry.configure(endpoint, OTEL_SERVICE_NAME, __version__)
            if endpoint
            else lambda: None
        )
    except RebrewConfigError as exc:
        # A malformed opt-in value: rebrew's message names the variable and the accepted values.
        _refuse(str(exc))
    except ValueError:
        from urllib.parse import urlsplit

        try:
            parts = urlsplit(endpoint)
            # A well-formed http URL is refused only for its host: rebrew sends plain
            # http to loopback alone unless the operator opts in.
            remote_http = (
                parts.scheme == "http"
                and bool(parts.hostname)
                and not (parts.username or parts.password)
            )
        except ValueError:
            remote_http = False
        reason = (
            "must use https for a host other than this machine; "
            f"plain http needs {telemetry.ALLOW_HTTP_ENV}=1"
            if remote_http
            else "must be an http(s) URL without credentials"
        )
        _refuse(f"RECOVERAGE_OTLP_ENDPOINT {reason}")

    # See `_attach_ops_log_handler`: dispatch failures must carry the
    # transport's request/trace correlation so a metric or span anomaly
    # lands on the line that explains it.
    _ops_log, _ops_log_handler = _attach_ops_log_handler()

    def answer(_config: rebrew_ops.WorkerConfig, name: str, body: bytes) -> tuple[int, bytes]:
        return dispatch(worker, name, body)

    # rebrew's op server with recoverage's op table: the names bound its routes, metrics and
    # span names, and every POST goes to recoverage's dispatch.
    server = _ops_server_type(host)(
        (host, resolved_port),
        rebrew_ops.WorkerConfig(worker.filestore, worker.workspace),
        token,
        resolved_concurrency,
        hosts,
        ops=OPS.keys(),
        answer=answer,
    )
    typer.echo(f"serving recoverage ops on http://{host}:{server.server_port}")

    # SIGTERM on POSIX, SIGBREAK on Windows (the Windows arm in
    # cli._stop_on_sigterm): a handler for a signal the platform cannot
    # deliver would leave the graceful drain unreachable there.
    _restores: list[Callable[[], None]] = []
    try:
        _restores.extend(
            _install_stop_handler(getattr(signal, _name), server.request_stop)
            for _name in ("SIGTERM", "SIGBREAK")
            if hasattr(signal, _name)
        )
    except BaseException:
        # serve_forever's finally below restores only once it runs; an
        # install that refuses partway (the second signum) left the first
        # pointing at a stop with no thread to drain it. Roll back every
        # signum this install already displaced.
        for _restore in _restores:
            _restore()
        raise
    try:
        server.serve_forever()
    finally:
        # Drain before close: ``server_close`` joins every request thread with
        # no timeout, so closing first makes the bounded drain (and its log)
        # unreachable while a call is hung -- the drain the SIGTERM handler
        # started is the one that must bound the wait. Close after it, so a
        # call still in flight at the timeout is joined only once the drain
        # has named it, never as the wait's first step.
        # Every step runs even when an earlier one raises: a drain that
        # fails must not skip ``server_close`` (leaking the listening socket
        # and its request threads), skip ``stop_telemetry``, or leave the
        # stop handlers installed.  Failures are logged and the first one
        # re-raised after the rest ran, so cleanup cannot strand resources
        # and the error is never swallowed.
        cleanup_error: BaseException | None = None

        def _step(name: str, fn: Callable[[], Any]) -> Any:
            nonlocal cleanup_error
            try:
                return fn()
            except BaseException as exc:
                if cleanup_error is None:
                    cleanup_error = exc
                _log.warning(
                    "Ops server shutdown step %s failed (%s: %s); continuing cleanup",
                    name,
                    type(exc).__name__,
                    exc,
                    extra=metrics.log_fields(
                        event="ops_shutdown_cleanup_failed",
                        step=name,
                        error=f"{type(exc).__name__}: {exc}",
                    ),
                )
                return None

        left = _step("drain", lambda: server.drain(DRAIN_TIMEOUT_SECONDS))
        _step("server_close", server.server_close)
        if left:
            _log.warning(
                "Ops server shutdown: %d request(s) still active after %gs drain timeout",
                left,
                DRAIN_TIMEOUT_SECONDS,
                extra=metrics.log_fields(
                    event="ops_shutdown_drain_timeout",
                    active_requests=left,
                    drain_timeout_s=DRAIN_TIMEOUT_SECONDS,
                ),
            )
        _step("stop_telemetry", stop_telemetry)
        for _restore in _restores:
            _step("restore_signal_handler", _restore)
        # Detach our log handler so a second serve in this process (an
        # embedding caller, a test) does not stack handlers and duplicate
        # every line. The cleanup steps above run under it, so it goes
        # only after them. Detach also restores the propagate/level the
        # attach displaced, so the host's root handler sees recoverage
        # lines again instead of the stranded propagate=False.
        _detach_ops_log_handler(_ops_log, _ops_log_handler)
        if cleanup_error is not None:
            raise cleanup_error
