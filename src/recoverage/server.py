"""Recoverage server — coverage dashboard for binary-matching projects.

Bottle WSGI app reading canonical project inputs through Rebrew's live model.
``recoverage._paths.coverage_source()`` resolves the serving project, or an
explicit ``RECOVERAGE_SNAPSHOTS`` directory for portable coverage exports.
Project ``db_dir`` settings have no role in either mode.
"""

from __future__ import annotations

import html
import importlib.util
import itertools
import logging
import re
import sys
import threading
from collections.abc import Callable, Collection, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from operator import attrgetter, itemgetter
from types import MappingProxyType
from typing import Any, Final, Literal, NamedTuple, cast, get_args, override
lazy import base64
lazy import gzip
lazy import hashlib
lazy import hmac
lazy import ipaddress
lazy import json
lazy import math
lazy import unicodedata
lazy from collections import deque
lazy from pathlib import Path, PurePath, PurePosixPath, PureWindowsPath
lazy from urllib.parse import quote, unquote, urlsplit

from bottle import BaseResponse, Bottle, HTTPResponse, request, response
from rebrew.coverage.db import KNOWN_CELL_STATES
from rebrew.coverage.toml import (
    BUCKET_OF_STATE,
    Cell,
    CoverageSnapshot,
    CoverageTomlError,
    Function,
    Global,
)
from rebrew.metadata.bindings import DATA_KINDS
from rebrew.metadata.data import DATA_STORAGE_KINDS
from rebrew.metadata.functions import canonical_status
lazy import brotli
lazy import zstandard as zstd
lazy from rebrew.workspace import (
    CONFIG_NAME,
    MATCHED_STATUSES,
    WorkspaceConfigError,
    WorkspaceNotFound,
    parse_va_candidates,
    read_config,
    target_binary,
    targets_table,
)

from recoverage import clock, config, metrics
from recoverage.config import RecoError, parse_ascii_int
from recoverage.logging_setup import LOG_FIELDS_ATTR as _LOG_FIELDS_ATTR
from recoverage.logging_setup import log_safe as _ls_log_safe
from recoverage.reporting import coverage_pct, truncate_text
lazy from recoverage._paths import config_fingerprint, coverage_source, stat_identity
lazy from recoverage._paths import project_dir as _project_dir
lazy from recoverage.documents import COVERAGE_GLOB, load_all, snapshot_set, versions
lazy from recoverage.documents import section_key as _documents_section_key
lazy from recoverage.documents import target_key as _documents_target_key

__all__ = [
    "ACTIVE_CONFIG",
    "AUTH_COOKIE_NAME",
    "BROTLI_DYNAMIC_QUALITY",
    "BROTLI_STATIC_QUALITY",
    "CACHE_NO_STORE",
    "CACHE_REVALIDATE",
    "CACHE_SHORT_LIVED",
    "DATA_MARKER_TYPES",
    "DATA_STORAGE_KIND_TYPES",
    "DLL_DATA",
    "DLL_LOCK",
    "FUNCTION_SORT_COLUMNS",
    "FUNCTION_SORT_FIELDS",
    "GZIP_DYNAMIC_LEVEL",
    "GZIP_STATIC_LEVEL",
    "HAS_PYGMENTS",
    "HSTS_MAX_AGE_SECONDS",
    "HTML_ERROR_TITLES",
    "LOG_FIELDS_ATTR",
    "LOOPBACK_HOSTS",
    "MAX_SEARCH_CHARS",
    "MAX_SLICE_SIZE",
    "MIN_COMPRESS_BYTES",
    "SUPPORTED_ENCODINGS",
    "ZSTD_STATIC_LEVEL",
    "CoverageDocumentError",
    "NameIndex",
    "RequestBodyError",
    "RequestBodyMalformedError",
    "RequestBodyTooLargeError",
    "SnapshotIndexKind",
    "accepted_encodings",
    "allowed_hosts",
    "app",
    "assets_dir",
    "auth_locked_peers",
    "binary_stamp",
    "canonical_fn_status",
    "cells_json",
    "clear_target_cache",
    "compress_payload",
    "compress_static_bodies",
    "compress_static_body",
    "compress_static_variants",
    "configure_security",
    "configure_startup",
    "contained_source_base",
    "cors_allowed_origins",
    "cors_enabled",
    "coverage_for",
    "coverage_snapshots",
    "coverage_version",
    "csp_for_path",
    "dashboard_csp",
    "db_target_ids",
    "db_unavailable_err",
    "decode_query_value",
    "find_dll_path",
    "fold_can_match_decimal",
    "fold_can_match_hex",
    "fold_match",
    "fold_match_folded",
    "fold_needle",
    "fold_text",
    "folded_columns_match",
    "folded_decimal_match",
    "folded_row_columns",
    "folded_va_columns",
    "fs_text_bytes",
    "fs_url_quote",
    "function_json",
    "function_rows",
    "function_sort_key",
    "functions_by_name",
    "global_json",
    "globals_by_name",
    "globals_by_va",
    "header_present",
    "hex_addr",
    "is_plain_relative",
    "json_accepted",
    "known_schema_versions",
    "library_keys",
    "load_dll",
    "load_metadata",
    "lookup_function",
    "lookup_global",
    "match_filesystem_spelling",
    "mtime_ns_to_utc",
    "origin_is_this_dashboard",
    "painted_state",
    "path_param",
    "peer_label",
    "query_param",
    "read_request_body",
    "register_script_hash",
    "request_is_https",
    "request_log_fields",
    "resolve_targets",
    "safe_etag",
    "section_key",
    "section_wire_row",
    "select_static_variant",
    "set_auth_cookie",
    "startup_config",
    "static_variant_key",
    "status_rows",
    "strip_ascii_whitespace",
    "target_key",
    "unreadable_documents",
    "verify_by_va",
    "verify_payload",
]


class CoverageDocumentError(RecoError, CoverageTomlError):
    """A coverage document could not be read, parsed or validated.

    The one error a library consumer catches for a broken coverage
    document: it is both a :class:`RecoError` (so the documented single
    ``except RecoError`` holds on the data path, where rebrew's own
    ``CoverageTomlError`` — a ``RebrewError``, not a ``RecoError`` —
    used to escape) and rebrew's ``CoverageTomlError`` (so existing
    handlers for that class keep working).  Raised by the readers in
    this module where a per-document failure becomes the answer; the
    portable/live document loaders in :mod:`recoverage.documents` keep
    raising rebrew's class for their own skipped-document rows.
    """


def _documents_guard[T](call: Callable[[], T]) -> T:
    """Run one ``documents`` read, turning an escaping ``ValueError`` into 503.

    ``documents`` files its own per-document failures as unreadable rows and
    converts the failures it can name (``ArithmeticError``, ``RecursionError``)
    to :class:`CoverageTomlError`, but a document integer spelled in hex can
    exceed the decimal digit limit ``json``/``int`` conversions enforce
    (power-of-two bases are exempt at parse time) and raise a bare
    ``ValueError`` out of the parse cache write or a bounds-check message.
    Escaping misses the unreadable arm, so one hostile file 500'd every
    snapshot route instead of the 503 ``db_unavailable`` contract; converting
    here, at the one boundary ``server`` owns, restores it.  The message
    carries no document value, so no spelling of the number is formatted.
    """
    try:
        return call()
    except ValueError as exc:
        raise CoverageDocumentError(f"coverage documents are unreadable: {exc}") from exc


# Thread-local compressor — python-zstandard gives ZstdCompressor instances NO
# thread-safety guarantees ("do not operate on the same instance from different
# threads") and releases the GIL inside compress(), so a shared instance raced
# on one ZSTD_CCtx and reproducibly segfaulted the server under concurrent
# requests.  One context per request thread (same pattern as
# disasm.get_capstone_md).
_ZSTD_COMPRESSOR_TLS = threading.local()


def _get_zstd_compressor(static: bool = False) -> zstd.ZstdCompressor:
    """Thread-local zstd compressor: level 3 dynamic, else static effort.

    A fresh compressor per call allocated a new context (measured ~20% of
    a small static fill's compress time, output byte-identical when reused
    across sizes).  Thread-local: one instance per request thread, never
    shared across threads.
    """
    attr = "static_compressor" if static else "compressor"
    compressor = getattr(_ZSTD_COMPRESSOR_TLS, attr, None)
    if compressor is None:
        level = ZSTD_STATIC_LEVEL if static else 3
        compressor = zstd.ZstdCompressor(level=level)
        setattr(_ZSTD_COMPRESSOR_TLS, attr, compressor)
    return compressor


# The shared Bottle application.  Defined up front — above the helpers and
# the auth/hooks section below — so a first top-down read of this module
# finds its central object early: api.py/ui.py import it and mount routes on
# it at import time; webapp.py composes both onto it.  The explicit
# ``Bottle`` annotation gives consumers of ``recoverage.app`` a named type
# instead of ``Any`` (bottle ships no ``py.typed``, so without it mypy
# infers the constructor as untyped).
app: Bottle = Bottle()

HAS_PYGMENTS = importlib.util.find_spec("pygments") is not None

# CORS — configured once at startup by the CLI before the server starts
# accepting requests.
_SECURITY_LOCK = threading.Lock()

# (CORS enabled, allowlist, token, Host allowlist).  ONE immutable tuple,
# replaced by a single assignment under ``_SECURITY_LOCK``, so a reader
# taking the four separately (CORS on, then the allowlist, then the
# token) cannot act on a torn configuration — CORS on with the previous
# allowlist, or a token from one configuration with another's Host
# allowlist.  ``configure_security`` is also the public WSGI-mount entry
# point and may be re-called while serving.
_SECURITY_POLICY: tuple[bool, tuple[str, ...], str, frozenset[str] | None] = (
    False,
    (),
    "",
    None,
)


def _security_snapshot() -> tuple[bool, tuple[str, ...], str, frozenset[str] | None]:
    """The current (CORS enabled, origins, token, allowed hosts) as one tuple.

    The origins and hosts are immutable tuples/frozensets, so a snapshot can
    never be mutated by a later ``configure_security``.
    """
    with _SECURITY_LOCK:
        return _SECURITY_POLICY


def cors_enabled() -> bool:
    """Whether CORS is enabled, read under the security lock."""
    return _security_snapshot()[0]


def cors_allowed_origins() -> tuple[str, ...]:
    """The CORS allowlist, read under the security lock."""
    return _security_snapshot()[1]


def allowed_hosts() -> frozenset[str] | None:
    """The Host allowlist, read under the security lock."""
    return _security_snapshot()[3]


# Loopback hostnames, ONE definition shared by the CLI's --bind guard, the
# regen endpoint's peer check and its no-Host fallback (see
# origin_is_this_dashboard), and the DNS-rebinding Host allowlist above.
# Membership tests only — order carries no meaning.
LOOPBACK_HOSTS: tuple[str, ...] = ("127.0.0.1", "::1", "localhost")


def _peer_is_loopback(addr: str) -> bool:
    """True when socket peer address *addr* connects from the local host.

    Exact LOOPBACK_HOSTS membership plus IPv4-mapped IPv6 spellings
    (``::ffff:127.0.0.1``): a dual-stack listener (e.g. ``--bind ::`` on
    Linux, where the OS default keeps IPv4 accepted on the v6 socket)
    reports IPv4 peers in mapped form, and plain string comparison would
    then 403 the operator's own browser on POST /api/regen.  Parsed with
    ipaddress rather than prefix-matching so hex spellings classify by
    value, not text.  Deliberately NOT wider than LOOPBACK_HOSTS: other
    127.x addresses stay rejected (pinned by tests).
    """
    if addr in LOOPBACK_HOSTS:
        return True
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    # .ipv4_mapped exists only on IPv6Address.
    if isinstance(ip, ipaddress.IPv6Address):
        v4 = ip.ipv4_mapped
        if v4 is not None:
            return str(v4) in LOOPBACK_HOSTS
    return str(ip) in LOOPBACK_HOSTS


def configure_security(
    *,
    cors_enabled: bool = False,
    cors_allowed_origins: Sequence[str] = (),
    auth_token: str = "",
    allowed_hosts: Collection[str] | None = None,
) -> None:
    """Install the startup request-policy state: CORS, bearer token, Host allowlist.

    ONE public entry point for the process-wide globals defined above.  The
    CLI configures them through this function instead of assigning server
    module attributes by name (one of which is private), so this module owns
    both the storage and when/how it may change.  Call it once at startup,
    BEFORE the WSGI server starts accepting requests.  It is also safe to
    re-call while serving: the four values are published as one immutable
    tuple under ``_SECURITY_LOCK``, and every request reads one snapshot,
    so a re-configure cannot leave a request acting on a torn configuration.

    Validation is fail-fast, the same floor the CLI applies to its flags and
    the environment: an ``auth_token`` carrying whitespace or a control
    character (``config.validate_token``) can never be presented by a client,
    whose credential arrives trimmed, so installing it would start a server
    that answers 401 to every reader while reporting ``token=set``.  A CORS
    origin that is not one a browser could send (``cli._is_browser_origin``'s
    ``scheme://host[:port]`` shape, tested here through ``normalize_origin``
    plus a round-trip) is likewise refused rather than stored: storing it
    verbatim would leave CORS on with an allowlist one entry short of what
    the caller wrote, which is the dropped-entry failure the CLI's own
    validation exists to prevent.  An ``allowed_hosts`` entry that no
    ``Host`` header could yield (see ``_hostname_of``) is refused the same
    way and for the same reason: ``_log_request`` compares the request's
    hostname against this set, so an entry spelling a scheme, a port, an
    empty string, or any character a browser never sends in a Host header
    would never match while reading as if it did — the operator believes
    the dashboard refuses other hosts and it refuses every host, including
    its own.  Entries are normalized to the lowercased hostname
    ``_hostname_of`` yields (``LOCALHOST`` and ``localhost`` are one
    entry), except a bare IPv6 literal (``::1``), which ``_hostname_of``
    cannot read without brackets but which is in ``LOOPBACK_HOSTS`` and
    therefore a spelling every existing caller passes.  Both refusals raise
    ``config.ConfigError`` naming the offending value class, never the
    token itself.
    """
    from recoverage.config import ConfigError, validate_token

    validate_token(auth_token or None, name="auth_token")
    if isinstance(cors_allowed_origins, (str, bytes)):
        raise ConfigError("cors_allowed_origins: pass a collection of strings, not one string")
    if isinstance(allowed_hosts, (str, bytes)):
        raise ConfigError("allowed_hosts: pass a collection of strings, not one string")
    normalized: list[str] = []
    for origin in cors_allowed_origins:
        candidate = normalize_origin(origin)
        if not candidate or candidate != origin:
            raise ConfigError(
                f"cors_allowed_origins: {origin!r} is not an origin a "
                "browser could send (scheme://host[:port])"
            )
        normalized.append(candidate)
    normalized_hosts: frozenset[str] | None = None
    if allowed_hosts is not None:
        hosts: set[str] = set()
        for host in allowed_hosts:
            bare = host[1:-1] if host.startswith("[") and host.endswith("]") else host
            try:
                ipaddress.ip_address(bare)
            except ValueError:
                is_ip_literal = False
            else:
                is_ip_literal = ":" in bare
            if is_ip_literal:
                hosts.add(bare.lower())
                continue
            hostname = _hostname_of(host)
            # The entry must be the bare hostname and nothing else: a
            # scheme or port the operator pasted is still RECOVERABLE by
            # _hostname_of (it extracts a hostname), so compare against
            # the entry with its case folded, not against the reduced
            # hostname alone, the same reduction cors_allowed_origins
            # takes above.  Only the case fold is forgiven here: an IDN
            # spelled in Unicode (münchen.de) and its punycode twin are
            # one host, and _hostname_of yields the punycode a browser
            # sends in Host, so the fold is hostname == _host_key of the
            # lowered entry -- forgiving case without forgiving a scheme
            # or port the extraction would otherwise drop silently.
            lowered_host = host.lower()
            if not hostname or hostname != _host_key(lowered_host):
                raise ConfigError(
                    f"allowed_hosts: {host!r} is not a hostname a "
                    "Host header could carry (pass the bare hostname, "
                    "lowercase, with no scheme or port; LOOPBACK_HOSTS "
                    "spells IPv6 loopback ::1)"
                )
            hosts.add(hostname)
        normalized_hosts = frozenset(hosts)
    global _SECURITY_POLICY
    # Only normalized origins reach storage: an unparsable stored value
    # would match every unparsable request Origin and echo itself back as
    # an allow-origin.  The four are published as one tuple so a reader
    # cannot act on a torn configuration.
    policy: tuple[bool, tuple[str, ...], str, frozenset[str] | None] = (
        cors_enabled,
        tuple(normalized),
        auth_token,
        normalized_hosts,
    )
    with _SECURITY_LOCK:
        _SECURITY_POLICY = policy


# The settings the process started with, exactly as ``config.active_config``
# rendered them for the startup banner, with the token as set/unset and
# never by value.  None until ``configure_startup`` runs, which only a real
# ``serve`` does: a WSGI harness that mounts the app reports None rather
# than a configuration it never resolved.
#
# Published so the RUNNING process can be asked what it is running with
# (``GET /api/health``).  ``recoverage config`` re-resolves the environment of
# the shell that runs it, which under a unit file or a container spec is not
# the server's environment: same flags, different answer.  This is the
# reading that cannot drift, and it is behind the auth hook like every other
# route.
ACTIVE_CONFIG: Mapping[str, str] | None = None


def configure_startup(settings: Mapping[str, str]) -> None:
    """Publish the resolved startup settings for /api/health to report.

    Takes the ALREADY RENDERED banner mapping rather than the individual
    flags, so the banner and the health report are the same rendering of the
    same values and cannot disagree.  Call it once at startup, before the
    listener binds.

    The published mapping is read-only: /api/health iterates it on request
    threads with no lock, so a mutable dict here would let any holder (or a
    second configure_startup caller mutating the dict it passed in, were the
    copy skipped) resize it mid-iteration.  Publishing a
    ``MappingProxyType`` over a private copy makes the snapshot immutable;
    the single global assignment is the publication, atomic under the GIL.
    """
    global ACTIVE_CONFIG
    ACTIVE_CONFIG = MappingProxyType(dict(settings))


def startup_config() -> Mapping[str, str] | None:
    """The startup settings :func:`configure_startup` published, or ``None``.

    The read-back beside :func:`configure_startup`, shaped like the
    ``allowed_hosts``/``cors_enabled``/``cors_allowed_origins`` readers beside
    :func:`configure_security`: a host that publishes its rendered settings
    can ask what is installed without reaching for the mutable
    :data:`ACTIVE_CONFIG` global on this (routeless) module.  ``None`` until
    :func:`configure_startup` runs, which only a real ``serve`` (or a host
    that chooses to) does; a mounted app that never published one reports
    ``None`` rather than a re-resolved default nobody set.
    """
    return ACTIVE_CONFIG


def _origin_candidate(value: str) -> str:
    """*value* in the spelling :func:`urlsplit` parses as an authority.

    Origins carry a scheme (``http://localhost:5173``); a bare Host header
    (``localhost:8001``) is a network-path reference, so the ``//`` prefix is
    what tells urlsplit to read the host out of it rather than treating the
    whole value as a path.  ONE spelling for all three header readers below
    (:func:`_hostname_of`, :func:`normalize_origin`, :func:`_authority_of`):
    a change to how a bare authority is read has to reach all of them or they
    stop agreeing on which host a request was addressed to.
    """
    return value if "://" in value else f"//{value}"


def _is_rejected_header_value(value: str) -> bool:
    """Whether *value* carries a character no plain Host/Origin header can.

    The one guard ``_hostname_of`` and its two sibling readers share:
    userinfo/escape characters (``@``, backslash, percent) plus whitespace
    and the C0/DEL/C1 control range, which ``urlsplit`` would otherwise
    carry into a hostname no browser can address.  Unicode format
    characters (category Cf: bidi overrides/isolates, zero-width and
    joiners, BOM) and U+FFFD are rejected too: ``urlsplit`` carries them
    into the hostname verbatim, so ``local<U+202E>host`` read as a
    different host to a human reviewing the log or a CORS allowlist while
    comparing unequal to the real one — a spoof/filter-bypass spelling no
    browser emits (an IDNA host never carries a literal Cf).
    """
    return (
        any(ch in value for ch in ("@", "\\", "%"))
        or "\ufffd" in value
        or any(
            ch.isspace()
            or ord(ch) < 32
            or 127 <= ord(ch) <= 159
            or unicodedata.category(ch) == "Cf"
            for ch in value
        )
    )


def _host_key(hostname: str) -> str:
    """*hostname* (already lowercased) in the ASCII spelling a browser sends.

    A browser serializes an IDN host as punycode (``xn--mnchen-3ya.de``
    for ``münchen.de``) in both ``Origin`` and ``Host``, while an operator
    writing a CORS allowlist naturally writes the Unicode spelling — and
    :func:`normalize_origin` is the reduction both sides pass through, so
    without this fold the Unicode entry installed, matched nothing, and
    the deployment came up an entry short exactly as a refused entry
    would, except silently.  Folding here, in the one reduction, keeps
    the stored entry, the request-path match and
    :func:`origin_is_this_dashboard`'s authority comparison on one
    spelling; the fold is idempotent, so the punycode a browser already
    sent round-trips unchanged.

    The stdlib ``idna`` codec is IDNA 2003: it maps ``ß`` to ``ss`` and
    final sigma to sigma where a browser's UTS-46 profile keeps them
    distinct (``xn--zca``), so those two hosts still do not converge —
    the punycode spelling an operator copies from the browser always
    works, and converging them needs an IDNA 2008/UTS-46 implementation,
    not a second hand fold.  A host the codec refuses (an empty or
    over-long label) keeps its spelling rather than failing the parse:
    it matches no browser origin either way, exactly as it did unfolded.
    IPv6 literals (``:`` in the host) pass through untouched.
    """
    if not hostname or ":" in hostname:
        return hostname
    try:
        return hostname.encode("idna").decode("ascii")
    except UnicodeError:
        return hostname


def _hostname_of(origin: str) -> str:
    """Lowercased hostname of an Origin/Host header value ("" if unparsable).

    Values containing userinfo/escape characters (``evil@host``, backslash,
    percent-encoding, control bytes, whitespace) are rejected — browsers never
    emit them in Host/Origin, so their presence means the value is not a plain
    header.

    The control range is C0, DEL and C1, not just ``ord < 32``: urlsplit
    carries U+0080-U+009F through into the hostname, so a value carrying one
    parses to a "host" no browser can address, and :func:`normalize_origin`
    would then store and echo it as an allowlist entry.
    """
    if _is_rejected_header_value(origin):
        return ""
    try:
        return _host_key((urlsplit(_origin_candidate(origin)).hostname or "").lower())
    except ValueError:
        return ""


def normalize_origin(origin: str) -> str:
    """Normalize an Origin URL to ``scheme://host[:port]`` for allowlist matching.

    ``http://localhost:5173`` → ``http://localhost:5173``; a scheme-default
    port is dropped (``http://localhost:80`` → ``http://localhost``) so both
    spellings match; IPv6 hosts keep their brackets
    (``http://[::1]:8001`` → ``http://[::1]:8001``).  Returns "" for
    unparsable or userinfo-bearing values.
    """
    # One parse, not two: ``_hostname_of``'s guard and this split judge the
    # same candidate, and the guard's verdict is exactly "hostname empty".
    # ``u.port`` raising is part of the same try, as it was when the guard
    # parsed alone and this split followed it.
    try:
        u = urlsplit(_origin_candidate(origin))
        if not u.hostname or _is_rejected_header_value(origin):
            return ""
        host = _host_key(u.hostname.lower())
        port = u.port
        scheme = u.scheme or "http"
        default_port = {"http": 80, "https": 443}.get(scheme)
        if port == default_port:
            port = None
        host_part = f"[{host}]" if ":" in host else host
        # `if port` spelled port 0 as no port: 0 is a port a URL can carry
        # (urlsplit resolves it) but no service listens on one, so dropping
        # it folded `http://box:0` onto `http://box` -- two authorities, one
        # allowlist entry.
        return f"{scheme}://{host_part}" + (f":{port}" if port is not None else "")
    except ValueError:
        return ""


def _authority_of(value: str) -> str:
    """Normalized ``host[:port]`` of a Host/Origin value, or "" when unparsable.

    Scheme-independent on purpose: a dashboard behind a TLS-terminating proxy
    is reached as ``Origin: https://box`` with ``Host: box``, and the question
    this answers is which service the page came from, not which scheme it used
    to get here.  Port 80 collapses for http (and bare, scheme-defaulting to
    http) and 443 for https, so ``http://box:80`` and ``box`` name one
    authority, while ``http://box:443`` keeps its port: collapsing both ports
    on both sides would conflate two different services on one host.
    """
    # One parse, for the reason ``normalize_origin`` records: the guard
    # and the split read one candidate, and port errors stay refusals.
    try:
        parsed = urlsplit(_origin_candidate(value))
        if not parsed.hostname or _is_rejected_header_value(value):
            return ""
        host = _host_key(parsed.hostname.lower())
        port = parsed.port
    except ValueError:
        return ""
    scheme = parsed.scheme or "http"
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None
    host_part = f"[{host}]" if ":" in host else host
    # `if port` here folded a spelled port 0 onto no port at all, which made
    # `origin_is_this_dashboard("http://127.0.0.1:0", "127.0.0.1")` answer
    # same-service for two different authorities.
    return f"{host_part}:{port}" if port is not None else host_part


def origin_is_this_dashboard(origin: str, host: str) -> bool:
    """Whether *origin* is the same service the request was addressed to.

    The authority allowed to drive a privileged operation is the page the
    operator is looking at, so this is a same-origin test against the request's
    own ``Host``, not a membership test against LOOPBACK_HOSTS.  Every other
    loopback port is a different origin with its own operator, and on a
    loopback bind that neighbour is exactly what the gate exists to exclude:
    a dev server, another local app, or anything an attacker can get a browser
    to load from one.  A page there passes a hostname check while being unable
    to read the response, so the request is both forged and silent.

    A request with no ``Host`` header (HTTP/1.0, some WSGI harnesses) cannot be
    compared, and browsers never send one, so the loopback-hostname rule
    stands in for it rather than refusing every such client.
    """
    if _hostname_of(origin) == "":
        return False
    request_host = _authority_of(host)
    if not request_host:
        hostname = _hostname_of(origin)
        if hostname in LOOPBACK_HOSTS:
            return True
        try:
            ip = ipaddress.ip_address(hostname)
        except ValueError:
            return False
        return isinstance(ip, ipaddress.IPv4Address) and ip.is_loopback
    return _authority_of(origin) == request_host


def hex_addr(address: int, width: int = 8) -> str:
    """``address`` as ``0x`` plus at least *width* lowercase hex digits.

    One definition for every address this package spells, and it lives here
    because the shared kernel below the route modules is the only place a
    sibling module's rule can live (the same reason :func:`is_plain_relative`
    is not in a handler).

    A negative *address* is document data rather than a programming error:
    ``Function.va`` and ``Global.va`` are ints the reader takes as stored, and
    a cell's ``start`` is added to a section's ``va`` to make one.
    ``f"{v:08x}"`` on a negative renders the SIGN inside the field --
    ``0x-0000001`` for -1 -- so a panel, a search index and a hex dump each
    printed something that is not a hex address at all, and that a reader
    pasting it into a debugger cannot resolve.  The unsigned reading of the
    same bits is the answer: it keeps the value and the column width.

    *width* is a FLOOR on the digit count, exactly as the ``f"{v:0{width}x}"``
    this replaces is one, so a 64-bit image's ``0x7ff6_1234_5678`` prints all
    sixteen digits beside the padded eight of a 32-bit one rather than losing
    its high bits to the field. Only a NEGATIVE is read at the width, because
    a negative carries no width of its own: the caller's supplies it, and -1
    is the 32-bit reading ``0xffffffff`` at width 8. ``width=0`` spells the
    bare magnitude, which is the second of the two search columns
    :func:`_folded_va_table` builds.

    The width is capped at 64 digits, the cap the SPA's ``format.hex``
    twin applies: an uncapped width sizes ``1 << (4 * width)`` for a
    negative address, so ``hex_addr(-1, 10**8)`` allocated a 50 MB mask
    (and formatted a 100M-digit string) for a value no caller pads past
    sixteen.  A positive wider than the cap still prints every digit —
    the cap bounds the padding and the mask, never the magnitude.
    """
    # A bool width is not a width (True formatted as 0Truex raised ValueError),
    # and a float width cannot size the mask shift; both spell as the default
    # rather than raising out of a render. Callers pass ints.
    if isinstance(width, bool) or not isinstance(width, int):
        width = 8
    digits = min(max(0, width), 64)
    if address < 0:
        magnitude = address & ((1 << (4 * digits)) - 1) if digits else abs(address)
    else:
        magnitude = address
    return f"0x{magnitude:0{digits}x}"


def fs_text_bytes(text: str) -> bytes:
    """*text* as the bytes the filesystem named it in, for hashing.

    Python reads a filename with ``os.fsdecode``, which is ``surrogateescape``:
    a name Linux holds as raw bytes outside UTF-8 (``coverage-ca\\xff.toml``,
    legal on ext4 and produced by a checkout, an archive or a copy from a
    Windows tool) reaches Python carrying U+DCFF, and ``str.encode("utf-8")``
    raises ``UnicodeEncodeError`` on it.  Every digest in this package is built
    from filenames or from values the documents derived from them, so the
    strict encode turned one such file in the coverage directory into a 500
    with a traceback on every request: the snapshot token, and every ETag
    derived from it, are computed before the handler can answer.

    ``surrogateescape`` on the way out is the exact inverse of ``os.fsdecode``,
    so the two distinct files stay distinct in the digest (the token still
    moves when either is rewritten or removed) and the round trip is lossless.
    A surrogate from anywhere else — a document cannot hold one, ``tomllib``
    rejects ``\\uD800`` — still raises, because only the filesystem's own
    spelling is recoverable.
    """
    return text.encode("utf-8", "surrogateescape")


def fs_url_quote(text: str) -> str:
    """*text* percent-encoded for a URL, the inverse of :func:`path_param`.

    ``urllib.parse.quote`` encodes a ``str`` through UTF-8 and raises
    ``UnicodeEncodeError`` on a surrogate — the U+DCFF a target id carries when
    the coverage file's NAME held a byte outside UTF-8, since
    ``documents.load_all`` reads that name with ``os.fsdecode``.  Every rendered
    link embeds the target id, so one such file raised inside
    :func:`recoverage.potato._build_url` and took the whole page down; the
    server's own digests already treat that id as a value through
    :func:`fs_text_bytes`, and a link has to be as tolerant as the value it
    names.

    :func:`fs_text_bytes` is the exact inverse of the ``os.fsdecode`` the name
    arrived through, so the bytes go into ``quote`` rather than the string:
    ``GAME\\udcff`` becomes ``GAME%FF``, one escape for the one byte the
    filesystem holds.  ``quote`` over ``str`` would have raised, and
    ``errors="surrogateescape"`` is not an argument it takes — the bytes are
    the only spelling of the value that is encodable at all.

    The reader side is :func:`path_param` and :func:`decode_query_value`, which
    leave such a segment percent-encoded rather than raising, so a link that
    names the value resolves to the value the filesystem already resolved it
    to.
    """
    return quote(fs_text_bytes(text))


#: What separates one length-prefixed :func:`safe_etag` part from the next.
#: The length prefix is what makes the framing unambiguous, since a part can
#: carry a NUL: a search term reaches the validator percent-decoded, and
#: ``?search=%00`` is one.  A printable delimiter would not survive a part
#: holding the same byte, so the separator is one a document and a query cannot
#: spell at all.
_ETAG_PART_SEP = "\0"


def _etag_part_tag(part: object) -> str:
    """The one-letter type tag :func:`safe_etag` folds in front of each part.

    ``bool`` before ``int``: ``True`` is an ``int`` instance, and the flags
    ``/data`` passes (``index``/``cells``) must not read as the numbers
    ``1``/``0`` a search term or a VA could spell in the same position.
    """
    if part is None:
        return "n"
    if isinstance(part, bool):
        return "b"
    if isinstance(part, int):
        return "t"
    return "s"


def safe_etag(*parts: object) -> str:
    """Deterministic ETag from arbitrary parts.

    Parts include request-controlled strings (VA, section, format) — they
    are hashed so no raw request data can ever reach a response header
    (bottle rejects control characters, but that is a library property,
    not the app's contract).  Hashed through :func:`fs_text_bytes`, so a target
    id that came off the filesystem as a surrogate-escaped name is a value
    rather than a 500.

    Every part is LENGTH-PREFIXED, not merely separated.  A separator alone
    makes the encoding ambiguous: the parts are a flat list, so a value
    carrying the separator reads as several parts, and two different requests
    that shaped two different responses hash the same string.  The function
    list is the reachable case — ``?search=`` and ``?sort=`` are free text, so
    ``search=a&sort=va:asc|5|3&limit=5&offset=3`` and ``search=a|va:asc|5|3
    &sort=va&limit=5&offset=3`` joined to one identical string and answered
    both requests with the same strong validator.  A client that had the
    first page cached revalidating the second got a 304 and kept rendering
    the first page's rows under the second page's controls.  Prefixing each
    part with its own length makes the encoding injective, so a validator
    names exactly one response and a 304 is only ever the answer to the
    request that earned it.

    Each part is also TYPE-TAGGED.  ``str(None)`` is ``"None"`` and
    ``str(True)`` lengths differ from ``str(1)``, so an untagged fold
    collided a section named ``None`` (``?section=None``) with the
    section-less request that passed ``None`` (``/data`` passes both
    spellings in one position): two different payloads shared one strong
    validator, and a client holding the first was answered 304 for the
    second.  The tag is one character (``n``/``t``/``b``/``s``) folded into
    the length prefix, so equal tags spell equal types and the encoding
    stays injective across types.
    """
    payload = _ETAG_PART_SEP.join(
        f"{_etag_part_tag(part)}{len(text)}:{text}" for part in parts for text in (str(part),)
    )
    digest = hashlib.sha256(fs_text_bytes(payload)).hexdigest()[:32]
    return f'"{digest}"'


def path_param(value: str) -> str:
    """Percent-decode one URL path component, as UTF-8, exactly once.

    Bottle routes on ``PATH_INFO`` as the WSGI server hands it over, which
    per PEP 3333 is the *raw* request target: a browser's ``%C3%A9`` and
    ``%20`` arrive still encoded.  Every route capture (``target``,
    ``va``, ``section``, ``filepath``) is therefore percent-encoded text, and a
    target id or filename holding a space, ``#``, ``?`` or a non-ASCII
    character never matches the database row, the section, or the file.
    Potato Mode already emits ``urllib.parse.quote``-escaped links, so the
    two halves disagreed.

    One pass only, and never a second: the result feeds path containment
    checks, so decoding twice would let ``%252e%252e%252f`` reach them as
    ``../``.  Escapes that are not valid UTF-8 decode with
    ``surrogateescape`` — the exact inverse of :func:`fs_url_quote` and of
    the ``os.fsdecode`` a filename was read with — so the ``%FF`` a link
    built from a coverage directory's ``GAME\\xff`` name carries resolves
    to the ``GAME\\udcff`` target the snapshot is keyed by, instead of
    naming a literal ``GAME%FF`` no snapshot holds (which answered an
    unbuilt target's empty snapshot, not a miss).  An invalid byte maps
    to U+DC80..U+DCFF, never to ``.`` or ``/``, so the one-pass decode
    gains no traversal spelling the strict decode did not already have.
    """
    return unquote(value, encoding="utf-8", errors="surrogateescape")


def is_plain_relative(path: PurePath) -> bool:
    """Whether *path* is a plain relative name, safe to join onto a base directory.

    ``anchor`` rather than ``is_absolute()``: on Windows a drive-relative name
    (``C:foo.c``) is not absolute, and joining one onto a base silently
    reinterprets it as ``<drive>:/foo.c`` instead of the file the caller named.
    An anchor covers every such form (the drive, the leading separator, and a
    UNC share) and is empty for a plain name on both path flavours.

    The one definition for every path that crosses into the filesystem from a
    request or from a coverage document, so a second spelling of the rule
    cannot answer for a different host than the one the guard was written for.
    The anchor and the parent-hop are judged under BOTH flavours: a
    Windows-shaped value (``C:\\evil``, ``a\\..\\b``) read through the host
    flavour on a POSIX host is a single opaque segment, so it passes the
    host check and then escapes the moment the tree is checked out on
    Windows — the document outlives the machine that serves it.
    """
    if path.anchor or ".." in path.parts:
        return False
    spelled = str(path)
    if not spelled:
        return True
    # Fast path for the overwhelmingly common plain name: with no backslash
    # the Windows and POSIX segmentations of *spelled* coincide (both split
    # only on ``/``), so the two flavour views below can only disagree with
    # the host verdict through a leading ``/`` (anchor in both) or a drive
    # colon in the first segment (Windows anchor).  Rejecting those two and
    # a ``..`` segment — the last already excluded by the host check over
    # the same ``/`` split — leaves no input on which the views could
    # answer False, so returning True here is the same answer, byte for
    # byte, without building either view.  Any name carrying a backslash
    # still takes the full two-view check below.
    if "\\" not in spelled and not spelled.startswith("/") and ":" not in spelled.split("/", 1)[0]:
        return True
    win_view = PureWindowsPath(spelled)
    if win_view.anchor or ".." in win_view.parts:
        return False
    posix_view = PurePosixPath(spelled)
    return not posix_view.anchor and ".." not in posix_view.parts


#: ``(directory, name)`` -> the spelling that exists under *directory*.
#: A code pane re-probes every segment of every opened file, and the probe
#: is two ``exists()`` stats plus two NFC/NFD normalizations of the same
#: names on every request.  The result is a pure function of the tree at
#: probe time, so it is memoized like the opened-file ETags beside it and
#: dropped whole by :func:`clear_target_cache` on every rebuild broadcast:
#: a file created or removed by the rebuild is then re-probed, and an
#: entry can never answer for a tree the rebuild replaced.  Bounded
#: oldest-first, because the key is a path an untrusted document supplies.
#: The generation counter is what keeps that promise under concurrency:
#: the key names no tree version (unlike the stamp-keyed ETag memo), so a
#: probe that straddles the broadcast clear would otherwise publish its
#: pre-rebuild answer into the emptied memo — or over the fresher entry a
#: post-rebuild probe already filed — and answer for the replaced tree
#: until the next broadcast.  A probe reads the generation beside its
#: miss and publishes only while it stands; on a mismatch it returns its
#: answer uncached, and the next caller re-probes.
_EXISTING_SPELLINGS: dict[tuple[str, str], str] = {}
_EXISTING_SPELLING_LOCK = threading.Lock()
_EXISTING_SPELLING_MAX = 512
_EXISTING_SPELLING_GEN = 0


def _existing_spelling(directory: Path, name: str) -> str:
    """*name* under *directory* as the filesystem itself spells it."""
    key = (str(directory), name)
    with _EXISTING_SPELLING_LOCK:
        hit = _EXISTING_SPELLINGS.get(key)
        if hit is not None:
            metrics.touch(_EXISTING_SPELLINGS, key)
            return hit
        generation = _EXISTING_SPELLING_GEN
    try:
        if (directory / name).exists():
            chosen = name
        else:
            other = unicodedata.normalize("NFD", name)
            if other == name:
                other = unicodedata.normalize("NFC", name)
            # No combining mark: the same string in both forms, so there is
            # no other spelling to try.
            chosen = name if other == name else other if (directory / other).exists() else name
    except OSError as exc:
        # A failed probe is not memoized: the next caller retries the stat
        # rather than keeping an answer the filesystem never gave.
        _log.debug(
            "Filesystem spelling probe for %r under %r failed: %s: %s",
            _log_safe(name),
            _log_safe(str(directory)),
            type(exc).__name__,
            _log_safe(str(exc)),
        )
        return name
    with _EXISTING_SPELLING_LOCK:
        if generation == _EXISTING_SPELLING_GEN:
            metrics.evict_oldest(_EXISTING_SPELLINGS, _EXISTING_SPELLING_MAX)
            _EXISTING_SPELLINGS[key] = chosen
    return chosen


def match_filesystem_spelling(base: Path, relative: str) -> str:
    """*relative* re-spelled the way the tree under *base* actually spells it.

    macOS stores what a checkout or a decompiler wrote in the DECOMPOSED form
    of any filename carrying combining marks, and hands the decomposed bytes
    back from a directory listing: ``café.c`` lands as ``cafe`` + U+0301 +
    ``.c``.  A coverage document holds the COMPOSED spelling rebrew wrote, and
    a composed path does not open a decomposed file, so the code panes 404 for
    a source file that is sitting there and the Potato source panel comes back
    empty.  Byte equality is the wrong test for a path on a filesystem that
    normalizes the bytes it stores.

    Each segment is probed in turn and the one that exists wins, so a tree
    that mixes the two forms resolves segment by segment instead of needing
    the whole path in one form.  A segment that exists under the spelling it
    was given is kept as it is, and a name that exists in neither form is
    returned unchanged, so a genuinely missing file still reads as missing and
    the caller still 404s.

    Callers run this AFTER :func:`is_plain_relative`, never before: the
    containment rule is checked on the spelling the request (or the document)
    supplied, and normalization only re-spells combining marks, so a path that
    was refused stays refused and one that was allowed can only become a name
    that exists inside the same root.
    """
    parts = PurePath(relative).parts
    if not parts:
        return relative
    spelled: list[str] = []
    current = base
    for part in parts:
        chosen = _existing_spelling(current, part)
        spelled.append(chosen)
        current = current / chosen
    return relative if tuple(spelled) == parts else "/".join(spelled)


def contained_source_base(project_dir: Path, paths: Any, target: str) -> tuple[str, Path] | None:
    """*(source_root, resolved base)* for a document's source root, or None.

    The per-row half of :func:`contained_source_path`, split out so a batch
    caller resolves the base (and this function's other per-row inputs) once
    for the whole batch instead of once per row: ``resolve()`` stats every
    component, and a batch lookup re-resolved the identical base on every
    row. The verdicts are the same ones the monolith returned, in the same
    order, and a caller that resolves a stale base for a batch is bounded by
    the batch itself -- the next request re-resolves.
    """
    # The target id verbatim, matching rebrew's `src/<target>` and the SPA's
    # fallback: a lowercased spelling only resolves on a case-insensitive
    # filesystem, so it read the real tree on macOS and Windows and missed it
    # on Linux.
    default_source_root = f"/src/{target}"
    source_root = (
        paths.get("sourceRoot", default_source_root)
        if isinstance(paths, Mapping)
        else default_source_root
    )
    # source_root is the containment base, so it gets the same plain-relative
    # rule as the file name: stripping only a leading "/" left a Windows-shaped
    # value ("C:/...", "\\...", "C:src") intact on the Windows build, where the
    # join then replaces the base and every is_relative_to below passes
    # trivially. An empty root is refused for the same reason: base would
    # become the whole project directory, and any files[0] would be read out of it.
    source_root = str(source_root).lstrip("/")
    if not source_root or "\x00" in source_root or not is_plain_relative(Path(source_root)):
        _log.debug("Source root %r is not contained in the project", source_root)
        return None
    try:
        base = (project_dir / source_root).resolve()
    except (OSError, ValueError) as exc:
        _log.debug("Source root %r cannot be resolved (%r)", source_root, exc)
        return None
    # The plain-relative rule above is lexical: it holds "src/evil" whatever
    # src/evil is, and resolve() follows a symlink. A base that leaves the
    # project makes every is_relative_to below pass trivially, because they
    # are all measured against the base that already escaped.
    if base == project_dir or not base.is_relative_to(project_dir):
        _log.debug("Source root %r resolves outside the project", source_root)
        return None
    return source_root, base


def _contained_source_file(base: Path, files: Any) -> Path | None:
    """The file under a resolved *base*, or None (see ``contained_source_path``)."""
    raw = files[0]
    # A coverage document is untrusted input and TOML puts no type on an
    # array element: `files = [1]` reaches Path() as a TypeError, and a name
    # carrying a NUL (legal in the document, impossible in a filename) makes
    # resolve() raise ValueError.
    if not isinstance(raw, str) or "\x00" in raw:
        return None
    if not is_plain_relative(Path(raw)):
        return None
    # After the refusal, never before it: the document spells the source path
    # composed and a macOS tree holds it decomposed, so the composed path
    # opened no file at all.
    raw = match_filesystem_spelling(base, raw)
    try:
        c_path = (base / raw).resolve()
    except (OSError, ValueError) as exc:
        _log.debug("Source path %r under %r cannot be resolved (%r)", raw, base, exc)
        return None
    if not c_path.is_relative_to(base):
        return None
    return c_path


def contained_source_path(
    project_dir: Path,
    paths: Any,
    target: str,
    files: Any,
) -> Path | None:
    """The function's C source, or None when the document cannot name one inside the project.

    Two containment checks, because the source root and the file name are
    separate inputs and either one can leave the tree. Anchored at the project
    directory: an older ``__file__``-relative anchor resolved inside the
    recoverage package and silently failed every C-source load.

    ``sourceRoot`` is document data, and its fallback is built from *target*,
    which is the request's ``?target=`` verbatim. A root that resolves outside
    the project names a tree this server does not serve. Anchored paths and
    ``..`` in the file name are rejected before ``resolve``, and the resolved
    path must sit under the root. A symlink that moves the root out of the
    project is refused against the project directory, which nothing has moved yet.
    """
    if not isinstance(files, list | tuple) or not files:
        return None
    resolved = contained_source_base(project_dir, paths, target)
    if resolved is None:
        return None
    return _contained_source_file(resolved[1], files)


_FUNCTION_STORE_CACHE: dict[tuple[str, Any, str], Path] = {}
_FUNCTION_STORE_CACHE_LOCK = threading.Lock()
_FUNCTION_STORE_CACHE_MAX = 64


def _function_store_dir(project_dir: Path, target: str) -> Path | None:
    """The ``metadata_dir`` of *target*, or None when the project config is unreadable.

    The function store under it is read through Rebrew's metadata API, which
    follows the backend the config selects (TOML files or the SQLite
    database) and answers an absent store with no rows.

    Memoized on the config stat: :func:`rebrew.config.load_config` parses
    ``rebrew-project.toml`` on every call (~1-3 ms), so a batch lookup that
    attached documentation per row paid it once per row.  The stat is the
    same token :func:`_get_targets_config` keys on, so an edit that moves
    ``metadata_dir`` or the backend invalidates the entry.  A failed config
    read is not cached and is retried on the next call, like the config memo.
    """
    fingerprint = config_fingerprint(project_dir)
    key = (str(project_dir), fingerprint, target)
    with _FUNCTION_STORE_CACHE_LOCK:
        if fingerprint is not None and key in _FUNCTION_STORE_CACHE:
            directory = _FUNCTION_STORE_CACHE[key]
            metrics.touch(_FUNCTION_STORE_CACHE, key)
        else:
            directory = None
    if directory is None:
        from rebrew.config import ConfigError, load_config

        try:
            cfg = load_config(project_dir, target=target)
        except ConfigError as exc:
            _log.debug(
                "Function store for target %s: target load failed (%s: %s); "
                "falling back to the default target",
                _log_safe(target),
                type(exc).__name__,
                _log_safe(str(exc)),
            )
            try:
                cfg = load_config(project_dir)
            except ConfigError as exc:
                _log.debug(
                    "Function store for target %s unreadable: %s: %s",
                    _log_safe(target),
                    type(exc).__name__,
                    _log_safe(str(exc)),
                )
                return None
        directory = Path(cfg.metadata_dir)
        if fingerprint is not None:
            with _FUNCTION_STORE_CACHE_LOCK:
                metrics.evict_oldest(_FUNCTION_STORE_CACHE, _FUNCTION_STORE_CACHE_MAX)
                _FUNCTION_STORE_CACHE[key] = directory
    return directory


def _function_store_token(project_dir: Path, target: str) -> Any:
    """Rebrew's own change token for *target*'s function metadata store.

    The detail route memoizes a body whose ``note``/``blocker`` come from
    this store, not from the coverage snapshot the memo keys on, so the
    token has to ride in that key (and in the ETag): an edit made through
    rebrew's metadata API moves neither document and would otherwise be
    invisible behind the memo and answered 304 forever. ``fingerprint()``
    is the cheap stat token every backend implements (empty when absent);
    a store that cannot be resolved answers ``None`` and the caller files
    nothing, exactly as a snapshot-less read does.
    """
    store_dir = _function_store_dir(project_dir, target)
    if store_dir is None:
        return None
    from rebrew.metadata.functions import METADATA_FILENAME, metadata_store

    try:
        return metadata_store(store_dir / METADATA_FILENAME).fingerprint()
    except (OSError, ValueError) as exc:
        _log.debug(
            "Function metadata fingerprint for target %s unreadable: %s: %s",
            _log_safe(target),
            type(exc).__name__,
            _log_safe(str(exc)),
        )
        return None


def _stored_names_source(
    stored: str,
    source: Path,
    *roots: Path,
    resolved_source: Path | None = None,
    resolved_roots: tuple[Path, ...] | None = None,
) -> bool:
    """True when *stored* is *source* relative to one of *roots*, or a suffix of that path.

    *resolved_source* / *resolved_roots* let a batch caller that already
    resolved the same paths (``contained_source_path`` resolves the source
    and the base) pass its answers in: ``Path.resolve()`` stats every
    component, and paying it again per row dominated a batch lookup.
    """
    from rebrew.metadata.functions import stored_file_matches

    text = stored.replace("\\", "/")
    if not text:
        return False
    if resolved_source is None:
        try:
            resolved = source.resolve()
        except (OSError, ValueError) as exc:
            _log.debug(
                "Function store: cannot resolve source %s: %s: %s",
                _log_safe(str(source)),
                type(exc).__name__,
                _log_safe(str(exc)),
            )
            return False
    else:
        resolved = resolved_source
    if resolved_roots is None:
        pairs: Any = ((root, None) for root in roots)
    else:
        pairs = zip(roots, resolved_roots, strict=True)
    for root, resolved_root in pairs:
        try:
            base = resolved_root if resolved_root is not None else root.resolve()
            rel = resolved.relative_to(base).as_posix()
        except OSError, ValueError:
            continue
        if stored_file_matches(text, rel):
            return True
    return False


def _row_note_blocker(
    project_dir: Path,
    target: str,
    module: str,
    va: int,
    source: Path,
    *,
    table: dict[tuple[str, int], dict[str, Any]] | None = None,
    store: Path | None = None,
    resolved_source: Path | None = None,
    resolved_roots: tuple[Path, ...] | None = None,
) -> tuple[str, str]:
    """Note and blocker from the ``MODULE.0xVA`` row whose ``file`` names *source*.

    Both strings are empty when the project has no function store, the row is
    missing, or its ``file`` names a different source. The ``.c`` is not read.

    *table* is the already-loaded metadata mapping for *store* (see
    ``_function_metadata_table``): a batch caller loads it once instead of
    paying ``get_entry``'s per-row fingerprint walk (stat main file +
    ``iterdir`` + per-fragment stat + digest token) for every row. The
    single-row caller keeps the ``get_entry`` arm, which clones the entry
    out of rebrew's cache, whereas *table* is that cache's own mapping and
    is read here, never mutated.
    """
    if not module:
        return "", ""
    if store is None:
        store = _function_store_dir(project_dir, target)
    if store is None:
        return "", ""
    if table is not None:
        import unicodedata

        entry = table.get((unicodedata.normalize("NFC", module), va)) or {}
    else:
        from rebrew.metadata.functions import get_entry

        try:
            entry = get_entry(store, va, module)
        except (OSError, ValueError) as exc:
            _log.debug(
                "Function metadata for %s %#x unreadable: %s: %s",
                _log_safe(module),
                va,
                type(exc).__name__,
                _log_safe(str(exc)),
            )
            return "", ""
    stored = entry.get("file")
    if not isinstance(stored, str) or not _stored_names_source(
        stored,
        source,
        store,
        project_dir,
        resolved_source=resolved_source,
        resolved_roots=resolved_roots,
    ):
        return "", ""
    note = entry.get("note")
    blocker = entry.get("blocker")
    # ASCII edges only (`strip_ascii_whitespace`), not `str.strip()`: a
    # note or blocker made of NBSP/ideographic spaces is stored text, and
    # the full strip erased it to "" here, so the row attached nothing and
    # both surfaces answered "no documentation" for a function that has
    # one. The SPA's `trimSearch`/`extractDocs` pair rounds off the same
    # six code units, so the two ends of the wire agree.
    return (
        strip_ascii_whitespace(note) if isinstance(note, str) else "",
        strip_ascii_whitespace(blocker) if isinstance(blocker, str) else "",
    )


def _function_metadata_table(
    project_dir: Path, target: str
) -> tuple[Path, dict[tuple[str, int], dict[str, Any]]] | None:
    """*(store, table)* for *target*, or None when there is no function store.

    The table is rebrew's own cached ``{(module, va): fields}`` mapping
    (``load_metadata(..., deepcopy=False)``): the fingerprint walk runs once
    per batch instead of once per row, and a store edit between rows of one
    batch is picked up by the next batch. Read-only to every caller here.
    An unreadable store logs once and answers None, the same verdict every
    row's ``get_entry`` used to log on its own.
    """
    store = _function_store_dir(project_dir, target)
    if store is None:
        return None
    from rebrew.metadata.functions import load_metadata

    try:
        return store, load_metadata(store, deepcopy=False)
    except (OSError, ValueError) as exc:
        _log.debug(
            "Function metadata store %s unreadable: %s: %s",
            _log_safe(str(store)),
            type(exc).__name__,
            _log_safe(str(exc)),
        )
        return None


def _attach_note_and_blocker(payload: dict[str, Any], note: str, blocker: str) -> None:
    """Attach *note*, and *blocker* only when the payload has none.

    The one spelling both ``_attach_row_documentation`` arms take, so the
    "document's own blocker wins" rule cannot drift between them.
    """
    if note:
        payload["note"] = note
    if blocker and not strip_ascii_whitespace(str(payload.get("blocker") or "")):
        payload["blocker"] = blocker


def _attach_row_documentation_resolved(
    payload: dict[str, Any],
    *,
    target: str,
    project_dir: Path,
    base: Path,
    table: tuple[Path, dict[tuple[str, int], dict[str, Any]]] | None,
    resolved_project: Path | None,
    resolved_store: Path | None,
) -> None:
    """Attach documentation using a batch's already-resolved base and table.

    The function half of :func:`_attach_row_documentation`, with the two
    per-row costs it used to re-pay taken as inputs: the source-root
    ``resolve()`` (identical for every row of one batch) and the metadata
    fingerprint walk behind every ``get_entry``. *table* is ``(store,
    mapping)`` or None (no store / unreadable, already logged once); a None
    table attaches nothing, which is what every row's ``_row_note_blocker``
    answered on its own.
    """
    module = payload.get("module")
    va = payload.get("va")
    if not isinstance(module, str) or isinstance(va, bool) or not isinstance(va, int):
        return
    if table is None:
        return
    source = _contained_source_file(base, payload.get("files"))
    if source is None:
        return
    store, mapping = table
    # A resolved root of None means its resolve() failed in the batch, so
    # that arm re-resolves per row exactly as the unhoisted join did.
    resolved_roots: tuple[Path, ...] | None = None
    if resolved_store is not None and resolved_project is not None:
        resolved_roots = (resolved_store, resolved_project)
    note, blocker = _row_note_blocker(
        project_dir,
        target,
        module,
        va,
        source,
        table=mapping,
        store=store,
        resolved_source=source,
        resolved_roots=resolved_roots,
    )
    _attach_note_and_blocker(payload, note, blocker)


def _attach_row_documentation(
    payload: dict[str, Any],
    *,
    target: str,
    paths: Any,
    project_dir: Path,
) -> None:
    """Put the function row's note on *payload*, and its blocker when the document has none.

    The coverage document carries ``blocker`` and does not carry ``note``. A
    dedicated ``MODULE.0xVA`` row holds both texts. The field
    is added only when the row has one, so a document with no matching row
    keeps the column set ``function_json`` already serves.
    """
    module = payload.get("module")
    va = payload.get("va")
    if not isinstance(module, str) or isinstance(va, bool) or not isinstance(va, int):
        return
    source = contained_source_path(project_dir, paths, target, payload.get("files"))
    if source is None:
        return
    note, blocker = _row_note_blocker(project_dir, target, module, va, source)
    _attach_note_and_blocker(payload, note, blocker)


def decode_query_value(raw: str) -> str:
    """Recover the UTF-8 a client sent for one already-decoded query value.

    Bottle hands query values over as latin-1 text, so ``?section=%C3%A9``
    arrives as ``Ã©``; re-encoding recovers the ``é`` the client meant.
    ASCII (the overwhelming majority: tokens, integers, format names) comes
    back byte-identical.

    A value that is not valid UTF-8 in latin-1, or already holds a character
    above U+00FF (a client that sent raw UTF-8 rather than escapes), is
    returned unchanged: it is already the text the caller meant.
    """
    try:
        return raw.encode("latin-1").decode("utf-8")
    except UnicodeEncodeError, UnicodeDecodeError:
        return raw


#: The one trim every surface reads through: ``config.strip_ascii_whitespace``
#: refuses Unicode whitespace (so a term made of a non-breaking space stays
#: a term, not the empty one), and the SPA's ``format.trimSearch`` removes
#: exactly the same ASCII run.  ``server.strip_ascii_whitespace`` below is
#: the name those surfaces (and the tests pinning the rule) read it by.
strip_ascii_whitespace = config.strip_ascii_whitespace


#: Longest ``?search=`` either surface accepts.  A longer term is compared
#: against every row of every function, and names nothing a user types.
#: Lives here, beside the trimming helper the term is read through, because
#: BOTH surfaces take the same term and the cap is the one bound on it: the
#: Potato grid copies the term into the link of every cell on the page, so an
#: uncapped one there is a multiplier rather than a per-row comparison, and
#: api.py's cap alone left the page a request could inflate by the cell count.
MAX_SEARCH_CHARS: Final = 500

#: Most bytes ONE disassembly or raw-slice read is built from, and the cap both
#: binary-snapshot surfaces take: api's ``?size=`` on ``/asm`` and ``/bytes``
#: (which clamp to it so one query string cannot mean two window sizes) and
#: potato's panel pane (whose size arrives from the document's own ``size``
#: column, not from a query, and was the one path that took it unbounded —
#: capstone expands a byte range into a Python object per instruction).  Here
#: rather than in one route module because a route module may not import a
#: sibling, and two spellings of one bound is how a request cap and a
#: document-driven read drift onto different windows for the same pane.
MAX_SLICE_SIZE: Final = 4096


def query_param(name: str, default: str = "") -> str:
    """One query-string value, percent-decoded as UTF-8.

    Bottle decodes query values with ``encoding='latin1'`` (see its module
    import of ``urlunquote``), so ``?section=%C3%A9`` reaches a handler as
    ``Ã©`` and matches no section while ``parse_qs`` on the same raw
    ``request.url`` — the path Potato Mode uses — yields ``é``.  The
    latin-1 round trip in :func:`decode_query_value` is what recovers it.
    """
    return decode_query_value(request.query.get(name, default))


def query_param_present(name: str) -> bool:
    """Whether the query string carries *name* at all, blank included.

    :func:`query_param` cannot answer that: ``?index=`` and an absent
    ``index`` both read as ``""``.  A flag whose absent spelling is its
    default must not admit the blank spelling as that same default:
    ``?limit=`` is a 400 on the functions list, so ``?index=``/``?cells=``
    read the same way here.  The mirror of :func:`header_present`.
    """
    return name in request.query


class RequestBodyError(RecoError):
    """The request body could not be handed to the caller as bytes.

    Both subclasses leave the connection's framing untrustworthy — the bytes
    after the stop point are still in the socket, and a keep-alive handler
    would read them as the next request — so a caller MUST answer with
    ``Connection: close`` whatever it says in the body.
    """


class RequestBodyTooLargeError(RequestBodyError):
    """The body is over the caller's cap.

    *limit* is the cap the caller passed to ``read_request_body`` and
    *declared* is the ``Content-Length`` the peer declared, when it was
    known before any byte was read (``None`` on the unframed/chunked arms,
    where only the running total is known).  Both are ``None`` when a
    caller constructs the error itself with only a message, so a handler
    can branch programmatically instead of parsing the message text.
    """

    def __init__(
        self, message: str, *, limit: int | None = None, declared: int | None = None
    ) -> None:
        super().__init__(message)
        self.limit = limit
        self.declared = declared


class RequestBodyMalformedError(RequestBodyError):
    """The body is framed in a way this reader will not accept."""


#: Bytes pulled from ``wsgi.input`` per read.  A body under the caller's cap is
#: a few reads either way, and an over-cap one stops within one chunk of the
#: cap, so this only bounds how much is in memory mid-read.
_BODY_READ_CHUNK = 64 * 1024

#: Longest a chunked size line may be before the body is refused outright: a
#: client sending megabytes of hex with no CRLF in sight is not one whose body
#: this reader is going to finish parsing.
_CHUNK_LINE_MAX = 1024

#: Total bytes a chunked body's TRAILER section may occupy before the body is
#: refused.  RFC 9112 7.1.2 allows trailers, and no client this dashboard talks
#: to sends one, but the loop that consumes them had no bound of its own: it
#: ended only on the final CRLF or on the socket deadline, so a peer streaming
#: 1 KiB trailer lines held its handler thread and its admission slot for the
#: whole :data:`devserver._CLIENT_SOCKET_TIMEOUT_SECONDS` — the one part of a
#: chunked body that outlived every other cap in this reader.  Bounded on the
#: running total rather than on a line count, so the bound is bytes of input
#: rather than bytes of a parse this does not perform.
_TRAILER_MAX_BYTES = 8 * 1024


def _declared_content_length() -> int | None:
    """The request's declared body length in bytes, or None when it has none.

    Read from ``CONTENT_LENGTH`` directly rather than through
    ``request.content_length``: that property returns -1 for a chunked request
    and for a body whose header the peer omitted, and a caller that treats -1
    as a length reads the socket until it blocks.

    A header that is PRESENT and unparsable raises
    :class:`RequestBodyMalformedError` rather than reading as "no length
    declared".  Returning None there was a fallback standing in for a failure
    the caller should have seen: ``read_request_body`` switches to the unframed
    read on a None, so ``Content-Length: 1_0``, ``Content-Length: ٤٠٩٦`` and
    ``Content-Length: -1`` each silently changed the read strategy instead of
    being refused, and the endpoint answered 400 about the JSON it found
    rather than about the framing it was sent in.  Every other ill-framed
    thing this reader meets — a chunk size line that is not hex, a body cut
    short of its declared size, a missing final CRLF — is already refused, and
    the connection is already framed to expect one, so this is the same answer
    for the same class of fault.  The value is a run of ASCII digits and
    nothing else: ``parse_ascii_int`` rejects a sign, and a negative declared
    length is not a length at all.
    """
    raw = request.environ.get("CONTENT_LENGTH", "")
    if not raw:
        return None
    try:
        return parse_ascii_int(raw)
    except ValueError as exc:
        raise RequestBodyMalformedError(f"Content-Length is not a byte count: {raw!r}") from exc


def _body_is_chunked() -> bool:
    """Return whether the body is chunked; reject unsupported transfer codings."""
    encoding = request.environ.get("HTTP_TRANSFER_ENCODING")
    if encoding is None:
        return False
    if not encoding.isascii() or encoding.strip(" \t").lower() != "chunked":
        raise RequestBodyMalformedError("unsupported Transfer-Encoding")
    return True


def _read_chunked_body(limit: int) -> bytes:
    """Read a chunked body, refusing once the DECODED size passes *limit*.

    The bound is on the decoded bytes, not on what was read, so a client
    cannot smuggle an oversize body past it in one large ``read()``: every
    chunk is checked as it arrives and the excess is never accumulated.
    """
    stream = request.environ["wsgi.input"]
    body = bytearray()
    while True:
        line = stream.readline(_CHUNK_LINE_MAX + 1)
        if not line or len(line) > _CHUNK_LINE_MAX or not line.endswith(b"\r\n"):
            raise RequestBodyMalformedError("unterminated chunk size line")
        size_field = line[:-2].split(b";", 1)[0].strip()
        if not size_field:
            # An empty size field is not the terminating chunk: a chunk-size
            # line is 1*HEXDIG (RFC 9112 7.1), so a bare CRLF or a line that is
            # only chunk extensions (";ext=1") carries no size at all. Reading
            # it as 0 ended the body here and answered 200 with whatever had
            # been accumulated so far, framing a truncated message as a
            # complete one.
            raise RequestBodyMalformedError("chunk size line carries no size")
        try:
            # parse_ascii_int, not int(x, 16): the latter takes digits from the
            # whole Unicode Nd set and accepts "_" as a separator, so a chunk
            # size of "1_0" declared 16 bytes where the client sent 2 and the
            # reader consumed the next 16 bytes of the connection, bytes
            # belonging to whatever request follows this one on a keep-alive
            # socket.  It also rejects every character outside the base's own
            # digit set, so the size is never negative and needs no sign check.
            size = parse_ascii_int(size_field.decode("ascii"), 16)
        except (UnicodeDecodeError, ValueError) as exc:
            raise RequestBodyMalformedError(f"not a hex chunk size: {size_field!r}") from exc
        if size > limit - len(body):
            raise RequestBodyTooLargeError(f"body over the {limit}-byte limit", limit=limit)
        if size == 0:
            # The terminating chunk, then optional trailers to the final CRLF.
            # The accumulated length is the bound: one trailer line under
            # _CHUNK_LINE_MAX can be read in a loop forever, and every line it
            # reads is another moment this handler thread and its connection
            # slot are held against a peer that will never finish.
            trailer_bytes = 0
            while True:
                trailer = stream.readline(_CHUNK_LINE_MAX + 1)
                if trailer in (b"\r\n", b"\n"):
                    break
                if not trailer:
                    # End of input where the trailer section's final CRLF was
                    # due, not the end of it: the message is truncated, and
                    # answering it 200 would hand the caller a body whose
                    # framing this reader knows is incomplete, with whatever
                    # the client sends next read as the rest of it.
                    raise RequestBodyMalformedError("truncated trailer section")
                if len(trailer) > _CHUNK_LINE_MAX:
                    raise RequestBodyMalformedError("oversize trailer line")
                trailer_bytes += len(trailer)
                if trailer_bytes > _TRAILER_MAX_BYTES:
                    raise RequestBodyMalformedError(
                        f"chunk trailers over the {_TRAILER_MAX_BYTES}-byte limit"
                    )
            return bytes(body)
        remaining = size
        while remaining:
            part = stream.read(min(remaining, _BODY_READ_CHUNK))
            if not part:
                raise RequestBodyMalformedError("chunk ended before its declared size")
            body += part
            remaining -= len(part)
        if stream.read(2) != b"\r\n":
            raise RequestBodyMalformedError("chunk not CRLF terminated")


def read_request_body(limit: int) -> bytes:
    """Read the request body, refusing anything over *limit* bytes.

    This replaces ``request.body`` on every path that reads a client-supplied
    payload.  Bottle's property drains the WHOLE declared body before the
    caller sees a byte of it, holding it in a ``BytesIO`` up to 100 KiB and
    spilling to a ``NamedTemporaryFile`` past that — so a request declaring
    ``Content-Length: 4000000000`` wrote 4 GB (to a tmpfs ``/tmp``, so RAM)
    before the endpoint's own 64 KiB cap could look at it, and that temporary
    file was released only when the environ dict holding it was collected.
    The cap was real; the resource it was meant to bound was allocated before
    the cap ran.

    Here the declared length is checked BEFORE a byte is read, so the oversized
    request costs one header comparison, and the read itself stops within one
    chunk of *limit* whatever the client sends after that.

    A framed body is read to its DECLARED length and no further.  Under the
    serving stack ``wsgi.input`` is the socket's buffered reader, and a
    ``read(n)`` on it returns only once *n* bytes have arrived or the peer has
    gone away: reading to EOF would park the handler until the client's socket
    deadline, while the client is itself waiting for the response.

    Raises :class:`RequestBodyTooLargeError` past *limit* and
    :class:`RequestBodyMalformedError` on framing this will not accept, which
    includes a ``Content-Length`` that is present but is not a byte count; see
    :class:`RequestBodyError` for what the caller owes the connection.
    """
    chunked = _body_is_chunked()
    declared = None if chunked else _declared_content_length()
    if declared is not None and declared > limit:
        raise RequestBodyTooLargeError(
            f"declared {declared} bytes over the {limit}-byte limit", limit=limit, declared=declared
        )
    stream = request.environ["wsgi.input"]
    if chunked:
        return _read_chunked_body(limit)
    body = bytearray()
    if declared is not None:
        while len(body) < declared:
            part = stream.read(min(_BODY_READ_CHUNK, declared - len(body)))
            if not part:
                raise RequestBodyMalformedError("body ended before its declared length")
            body += part
        return bytes(body)
    # No Content-Length to compare: read up to the cap and one byte, so an
    # unframed oversize body is detectable rather than read to its end.
    while len(body) <= limit:
        part = stream.read(min(_BODY_READ_CHUNK, limit + 1 - len(body)))
        if not part:
            return bytes(body)
        body += part
    raise RequestBodyTooLargeError(f"body over the {limit}-byte limit", limit=limit)


#: The live view the input stats were computed for, and those stats.
_live_stats_memo: tuple[object, tuple[tuple[str, int, int], ...]] | None = None
#: Held across the check-compute-publish sequence in :func:`_live_input_stats`,
#: so a herd of cold requests pays one ``coverage_inputs`` walk per view
#: instead of one per thread, and an older view's stats cannot publish over a
#: newer view's memo after the newer one landed.  The walk stays under the
#: lock for the same reason ``api`` single-flights its ``/data`` build: the
#: lock is the single-flight claim, released only after the memo is filled.
_live_stats_memo_lock = threading.Lock()


def _live_input_stats(source: Path) -> tuple[tuple[str, int, int], ...]:
    """``(name, mtime_ns, size)`` of every input the loaded targets' coverage reads.

    Rebrew's ``coverage_inputs`` per target, the stat rows its live view keys on.
    ``load_project_coverage`` returns the same view object until an input
    changes, so the stats are computed once per view, not once per request.
    """
    global _live_stats_memo
    from rebrew.config import load_config
    from rebrew.coverage.project import coverage_inputs, load_project_coverage

    view = load_project_coverage(source)
    # Double-checked under the lock: the first read keeps the hot path
    # lock-free, and a thread that waited behind the compute re-reads the memo
    # the winner published instead of walking the inputs a second time.
    memo = _live_stats_memo
    if memo is not None and memo[0] is view:
        return memo[1]
    with _live_stats_memo_lock:
        memo = _live_stats_memo
        if memo is not None and memo[0] is view:
            return memo[1]
        rows = {
            (row[0], row[1], row[3])
            for target in view.snapshots
            for row in coverage_inputs(load_config(source, target=target))
        }
        stats = tuple((Path(path).name, mtime, size) for path, mtime, size in sorted(rows))
        # File the stats only while *view* is still the loaded one: a rebuild
        # that landed during the walk superseded it, and its stats returned
        # here describe the snapshot this caller loaded, but filing them
        # would pin the memo to a dead view every later caller then misses.
        # The re-read is rebrew's 250 ms cached view, and a failure there
        # leaves the pre-walk memo standing rather than losing this answer.
        try:
            still_current = load_project_coverage(source) is view
        except Exception as exc:
            # The fallback decides by identity alone; say so on the log, or a
            # recheck that could not run files its stats under a guess and
            # the freshness verdict never learns the guess was made.
            _log.warning(
                "live-input stats recheck failed for %s: %s: %s",
                _log_safe(str(source)),
                type(exc).__name__,
                _log_safe(str(exc)),
                extra=metrics.log_fields(
                    event="live_input_stats_recheck_failed",
                    error=f"{type(exc).__name__}: {exc}",
                ),
            )
            still_current = _live_stats_memo is None or _live_stats_memo[0] is view
        if still_current:
            _live_stats_memo = (view, stats)
        return stats


def _coverage_file_stats() -> tuple[tuple[str, int, int], ...]:
    """``(name, mtime_ns, size)`` for every coverage document, name-sorted.

    The directory scan behind the rendered freshness stamp
    (:func:`_newest_mtime_ns`) and the health block's file list.  The change
    token and the SSE watcher read :func:`recoverage.documents.versions`
    instead, which keys on content: a stamp is a time a reader is shown, a
    token is whether anything they would be shown changed.  Sorted because a
    directory listing's order is not a fact about the files; a file that
    vanishes between the listing and the stat is skipped, and the next call's
    differing key catches the miss.
    """
    source = coverage_source()
    if config.snapshot_override() is None and (source / "rebrew-project.toml").exists():
        return _live_input_stats(source)
    entries: list[tuple[str, int, int]] = []
    for path in source.glob(COVERAGE_GLOB):
        try:
            st = path.stat()
        except FileNotFoundError:
            _log.debug(
                "coverage file %s vanished before its stat",
                _log_safe(path.name),
            )
            continue
        except OSError as exc:
            _log.warning(
                "cannot stat coverage file %s for the freshness stamp: %s: %s",
                _log_safe(path.name),
                type(exc).__name__,
                _log_safe(str(exc)),
                extra=metrics.log_fields(
                    event="coverage_file_stat_failed",
                    path=path.name,
                    error=f"{type(exc).__name__}: {exc}",
                ),
            )
            continue
        entries.append((path.name, st.st_mtime_ns, st.st_size))
    entries.sort()
    return tuple(entries)


#: Last ``(source, versions)`` pair folded by :func:`snapshot_db_mtime` and
#: its token.  One request takes the token two or three times (potato's
#: handler and render, the function list's publish re-check), and each take
#: re-joined every document name/version and re-hashed the payload for the
#: same answer.  The memo is keyed on the ``versions`` tuple itself, which
#: every call still reads fresh (the directory scan that detects a rebuild),
#: so an unchanged tuple proves the folded value cannot differ -- the join,
#: the hash and the size sum are pure functions of it -- and a changed tuple
#: misses and refolds.  Nothing about what moves the token changes.
_SNAPSHOT_TOKEN_MEMO: tuple[Path, tuple[tuple[str, str, int], ...], tuple[int, int]] | None = None


def snapshot_db_mtime() -> tuple[int, int] | None:
    """Return (fingerprint, total size) of the coverage documents, or None.

    The replacement for the WAL-aware ``coverage.db`` snapshot: the token
    folds every ``coverage-*.toml`` (its name and the CONTENT version
    :func:`recoverage.documents.versions` reports, the sha256 of its bytes)
    into one int, and element 1 is their total size, which `/api/health`
    publishes as the coverage size.  Callers must treat the fingerprint as an
    opaque change token, never as an mtime.

    Content, not ``(mtime, size)``: rebrew's writer replaces every document on
    every build, and a build that changed nothing writes the same bytes, so a
    stat-keyed token threw away every memo, moved every ETag and broadcast
    ``db-updated`` for a rebuild with nothing to show.  Reading the versions
    loads any document that changed, which the request taking the token was
    about to do anyway.

    A directory holding no document reads as None, which is the old missing-file
    answer: every DB-derived memo keys on this, every ETag is built from it, and
    the endpoints answer the 503 ``db_unavailable`` contract a moment later.
    A single file's version is not enough here the way it was for SQLite: a
    rebuild writes one document per target, so a target added, removed or
    rewritten anywhere in the directory has to move the token.

    EVERY coverage-derived cache key and ETag must be built on this snapshot,
    not raw ``st_mtime`` on one file.
    """
    global _SNAPSHOT_TOKEN_MEMO
    source = coverage_source()
    entries = _documents_guard(lambda: versions(source))
    if not entries:
        return None
    memo = _SNAPSHOT_TOKEN_MEMO
    if memo is not None and memo[0] == source and memo[1] == entries:
        return memo[2]
    # The name is length-prefixed, so a target id carrying a colon or a NUL
    # cannot shift where the version starts or an entry ends.
    payload = "\0".join(f"{len(name)}:{name}:{version}" for name, version, _size in entries)
    # fs_text_bytes, not encode("utf-8"): a name the filesystem spelled as raw
    # bytes outside UTF-8 reaches this as a surrogate-escaped str and the
    # strict encode raised, so one such file in the coverage directory turned
    # every endpoint that keys on this token into a 500.
    digest = hashlib.sha256(fs_text_bytes(payload)).digest()
    token = (int.from_bytes(digest[:8], "big"), sum(size for _n, _v, size in entries))
    _SNAPSHOT_TOKEN_MEMO = (source, entries, token)
    return token


#: Nanoseconds in a second, and in a microsecond: the two constants the
#: file-mtime conversion below is written in.
_NS_PER_SECOND = 1_000_000_000
_NS_PER_MICROSECOND = 1_000

#: The first and last instants :class:`datetime` can represent, as whole
#: seconds since the epoch.  An mtime is attacker-adjacent input: it comes off
#: the filesystem, so a restored tree, a bad RTC, a ``touch -d`` or a
#: filesystem whose own clock runs ahead can carry a value outside this range
#: (a year-10000 stamp is reachable with ``os.utime`` on any Linux box, and
#: FAT's own 2-byte year field tops out in 2107), and ``datetime`` raises on
#: one, which took ``/api/health`` and Potato's footer down with it: a
#: freshness stamp is never worth a 500 over a stamp the clock cannot name.
#: Clamping reports the extreme instead, and the extremes are the right
#: answer: both surfaces are rendering "as far from now as a timestamp can
#: say", which is what an unrepresentable mtime means.
_MIN_MTIME_SECONDS = -62_135_596_800  # 0001-01-01T00:00:00Z
_MAX_MTIME_SECONDS = 253_402_300_799  # 9999-12-31T23:59:59Z

#: The instant an mtime counts from.  The conversion adds to it instead of
#: calling ``datetime.fromtimestamp``, which goes through the C runtime and on
#: Windows raises ``OSError`` for a second past 3000 or before 1970, inside
#: the clamped range.
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


def mtime_ns_to_utc(mtime_ns: int) -> datetime:
    """The instant *mtime_ns* names, as an aware UTC datetime.

    One definition of the file-mtime rendering both freshness surfaces use
    (``/api/health``'s ``mtime_utc`` and Potato Mode's footer stamp), and
    integer arithmetic all the way through: ``mtime_ns / 1e9`` is a float
    second, which cannot hold a nanosecond, so a float conversion rounds to
    the nearest one and reports a stamp up to half a second LATE.  Potato
    renders that rounded value to the minute, so a file written at
    12:34:59.999999999 is stamped "12:35 UTC" for a rebuild that has not
    happened yet.  Splitting into whole seconds plus a microsecond remainder
    truncates instead, which is the only direction a freshness stamp may
    err in: the served data never lags the stamp.

    The seconds are clamped to the range :class:`datetime` spans before the
    conversion, because the value comes off the filesystem and an mtime
    outside that range raises rather than rendering (see
    :data:`_MIN_MTIME_SECONDS`).  The remainder rides on top of the clamped
    second, which stays inside the range: the last representable whole second
    still has a microsecond field to add to.
    """
    seconds, nanoseconds = divmod(mtime_ns, _NS_PER_SECOND)
    if seconds < _MIN_MTIME_SECONDS:
        # Below the range: clamp to the extreme itself.  The remainder is
        # positive (divmod floors), so riding it on the clamped second
        # would report an instant up to a second AFTER the extreme for a
        # stamp that predates it.
        return _EPOCH + timedelta(seconds=_MIN_MTIME_SECONDS)
    seconds = min(seconds, _MAX_MTIME_SECONDS)
    return _EPOCH + timedelta(seconds=seconds, microseconds=nanoseconds // _NS_PER_MICROSECOND)


def _newest_mtime_ns() -> int | None:
    """Newest mtime_ns across the coverage documents, or None when there are none.

    The stat scan behind the rendered freshness stamp, as a plain instant
    instead of an opaque token: for the surfaces that RENDER the freshness time
    (``/api/health``, Potato Mode's footer stamp) rather than key a cache on it.
    """
    entries = _coverage_file_stats()
    if not entries:
        return None
    return max(mtime_ns for _name, mtime_ns, _size in entries)


# ── Coverage snapshots ─────────────────────────────────────────────
#
# Every fact the dashboard serves comes from one call to `documents.load_all`,
# which builds each `coverage-<target>.toml` through rebrew's snapshot reader
# (deriving what the SQLite schema used to materialize: per-section buckets,
# byte coverage, the by-VA index).  It is memoized per file on the file's stat,
# and the parse persists across restarts, so an unchanged
# directory returns THE SAME mapping and the SAME snapshot objects.  That
# identity is the change token every DB-derived cache here keys on, exactly the
# role the WAL-aware fingerprint played against SQLite.
#
# The snapshot replaces `read_snapshot`'s pin as well: a snapshot is frozen
# (every collection is a tuple or a MappingProxyType), so a response built from
# one can never pair one build's cells with the next build's functions — the
# consistency the SQLite read transaction bought, now held by the type.


def coverage_snapshots() -> Mapping[str, CoverageSnapshot]:
    """Every target's snapshot, keyed by target id.

    Raises :class:`CoverageTomlError` when the directory holds no readable
    document at all, which is the missing-or-corrupt database of the
    SQLite era: a project with nothing to serve answers 503, not an empty
    dashboard.  One unreadable document beside readable ones is skipped by the
    reader with a warning naming the file, and the other targets keep serving.
    """
    snapshots = _documents_guard(lambda: load_all(coverage_source()))
    if not snapshots:
        raise CoverageDocumentError(
            f"{coverage_source()}: no readable coverage targets; "
            "inspect project inputs or offline snapshots"
        )
    return snapshots


def db_target_ids() -> list[str]:
    """Target ids the coverage source alone knows about, sorted.

    The read-only counterpart to :func:`resolve_targets`: the ids written by the
    last build, before the project config contributes a target that has never
    been built.  An empty source is an empty list here rather than an error,
    because this is also what the config-only fallback target list is built
    from.
    """
    return sorted(_documents_guard(lambda: load_all(coverage_source())))


def unreadable_documents() -> list[dict[str, str]]:
    """Every coverage document the reader skipped, as served by ``/api/targets``.

    ``file`` is the document's name (never its path), ``target`` the id the
    name carries and ``error`` why it did not load.  In live mode every row's
    ``file`` is the project file (``rebrew-project.toml``) and ``target`` the
    failed target.  A directory whose only
    document is corrupt otherwise reads as one with no document at all, and a
    broken document beside good ones drops its target from every list without
    a word, so the surfaces that list targets name these beside them.
    """
    return unreadable_rows(_documents_guard(lambda: snapshot_set(coverage_source()))[1])


def unreadable_rows(rows: tuple[tuple[str, str, str], ...]) -> list[dict[str, str]]:
    """Shape :func:`documents.snapshot_set` unreadable rows for the wire."""
    return [{"file": name, "target": target, "error": reason} for name, target, reason in rows]


#: Re-exported so api/potato keep joining through ``server.section_key``
#: while the fold lives beside ``target_key`` in ``documents``.
section_key = _documents_section_key  # noqa: TID255 -- re-export resolves at load, by design


def target_key(target: str) -> str:
    """The canonical identity of a target id, for every join between two spellings.

    A target id reaches this package from two sources that are not required to
    agree on case: ``rebrew-project.toml`` spells it under ``[targets.<id>]``,
    and the last build spells it in ``db/coverage-<id>.toml``.  Nothing in
    either vocabulary constrains the case, so a project that configures
    ``[targets.game]`` and builds a target whose id is ``GAME`` carries two
    spellings of one target.

    On a case-sensitive filesystem those are two files, and the second is
    honestly a target that was never built.  On a case-INSENSITIVE one — macOS's
    default APFS and HFS+, every Windows volume — the coverage directory's glob
    returns the file ONCE, so the document-derived list holds only ``GAME`` and
    the config-derived list only ``game``.  Every join that compared the two
    with ``==`` then failed: ``coverage_for("game")`` missed the map and
    returned a snapshot with no sections, and ``/api/targets/game/stats``
    answered **200 with every figure zero** for a target whose coverage was on
    disk.  The data was unreachable by every id the dashboard listed, and the
    one a reader saw was indistinguishable from a fresh checkout.

    Folding both sides is what makes the answer the same on every host, and
    ``str.casefold`` rather than ``str.lower`` because this is the same folding
    :func:`fold_text` applies to every name the SPA searches, and ``ß`` /
    ``SS`` is a target id the same way it is a symbol name.

    The identity is a COMPARISON key, never a displayed one: :func:`resolve_targets`
    keeps emitting each id in its own spelling, so the target picker still shows
    what the config wrote and what the file is called.
    """
    return _documents_target_key(target)


def coverage_for(target: str) -> CoverageSnapshot:
    """The snapshot for *target*, or an empty one it has never been built.

    A target the project config declares but no build has written is still
    addressable — :func:`resolve_targets` lists it, so the endpoints must answer
    it.  The SQLite reader answered those from an empty table set (every query
    returned no rows); the TOML equivalent is a snapshot with no sections, no
    cells and no functions, so the response shapes are the same empty ones.

    The lookup is a fold on both sides through :func:`target_key`, so a target
    whose id the config spells differently from the document it was built into
    still finds its data on a case-insensitive filesystem — where the glob that
    found the document returned it once and no spelling of it was reachable
    otherwise.  The exact lookup is tried first and the fold only runs on a
    miss: a target id that IS the document's own spelling, which is every
    request on a case-sensitive host, never pays for it.
    """
    target = unicodedata.normalize("NFC", target)
    snapshots, _unreadable, _versions = _documents_guard(lambda: snapshot_set(coverage_source()))
    snapshot = snapshots.get(target)
    if snapshot is not None:
        _note_db_readable()
        return snapshot
    # Only the miss path pays for the failure list: it is read off the same
    # state the snapshots came from, so building it on every hit (the
    # common case) was pure redundant work per request.
    failures = unreadable_rows(_unreadable)
    failed = next((row for row in failures if row["target"] == target), None)
    if failed is not None:
        raise CoverageDocumentError(f"{target}: {failed['error']}")
    wanted = target_key(target)
    snapshot = next(
        (snap for tid, snap in snapshots.items() if target_key(tid) == wanted),
        None,
    )
    if snapshot is not None:
        _note_db_readable()
        return snapshot
    failed = next(
        (row for row in failures if target_key(row["target"]) == wanted),
        None,
    )
    if failed is not None:
        raise CoverageDocumentError(f"{target}: {failed['error']}")
    return CoverageSnapshot(
        target=target,
        version=0,
        sections=MappingProxyType({}),
        functions=(),
        globals=(),
        verify_results=(),
        history=(),
        function_stats=MappingProxyType(
            {
                "total": 0,
                "covered_bytes": 0,
                "matched_bytes": 0,
                "total_bytes": 0,
                "by_status": MappingProxyType({}),
                "by_module_counts": MappingProxyType({}),
            }
        ),
        paths=MappingProxyType({}),
    )


def coverage_version(snap: CoverageSnapshot) -> str:
    """The schema version of *snap*, as the string the SPA compares.

    `db_version` used to be a metadata row; the TOML document stamps its own
    format version, and it is the only version a client can be told.  Spelled as
    a string because that is what the served payload always carried and what the
    SPA compares against ``known_schema``.
    """
    return str(snap.version)


def known_schema_versions() -> list[str]:
    """The format versions of the coverage documents this server just read, sorted.

    The served ``known_schema`` list, so the format version reaches the client
    from the server rather than from a copy hardcoded in the bundle, which
    would drift as rebrew advances the format.

    Read off the snapshots, NOT off what the reader supports, and that is a
    tautology today: ``rebrew.coverage.toml`` raises on any document whose
    ``version`` is not the one it reads, so every snapshot that exists carries
    that single version and this list can only ever name it. An empty list means
    no readable document, which is the 503 ``db_unavailable`` contract the
    caller answers before a payload is ever serialized. The field therefore
    cannot tell a client "this build does not understand the file" — that
    document is never readable, so it never reaches a client. Making it carry
    that meaning needs the reader's ACCEPTED set, which rebrew does not export.
    Both ``/data`` and ``/potato`` answer the unreadable case with the 503
    ``db_unavailable`` contract instead, which is where the reader's own
    message naming the file surfaces.

    Pinned by ``tests/test_server.py::TestCoverageVersionGate``, which fails if
    a version the reader refuses can ever reach this list.
    """
    snapshots = _documents_guard(lambda: load_all(coverage_source()))
    return sorted({str(snap.version) for snap in snapshots.values()})


def _if_none_match_matches(raw: str, etag: str) -> bool:
    """Whether an ``If-None-Match`` header value already covers *etag*.

    ONE spelling of RFC 9110's conditional-request comparison: a
    comma-separated list, the ``*`` wildcard, and weak validators
    (``W/"..."``) matched weakly.  Every ETag-bearing surface answers
    revalidation through here, so the accepted spellings cannot drift.
    """
    # ASCII trim only, never ``str.strip()``: HTTP optional whitespace is
    # SP/HTAB, so an NBSP-padded validator is not the validator it names.
    for item in raw.split(","):
        cand = strip_ascii_whitespace(item)
        if cand == "*":
            return True
        if cand == etag:
            return True
        # Strip the weak prefix W/ per RFC 9110.
        if cand.startswith("W/") and strip_ascii_whitespace(cand[2:]) == etag:
            return True
    return False


def etag_or_304(snap: tuple[int, int] | None, *parts: object) -> str | None:
    """DB-freshness ETag over the document snapshot *snap* + *parts*; 304 on match.

    Shared tail of every cacheable DB-derived endpoint (/api/targets, /stats,
    /data, the function list, the function detail route, /asm, /bytes,
    /potato): compute ``safe_etag(snap[0], parts...)``, answer
    ``If-None-Match`` with a 304, else hand the ETag back for the caller to
    attach to its response.  Callers pass their own
    :func:`snapshot_db_mtime` result — endpoints that also key a memo on
    that snapshot (/data) stat the DB exactly once.  Returns None when *snap*
    is None (DB unreadable) — the caller then sends no ETag (the endpoint
    itself fails with 503 shortly after).

    Counts the conditional GET both ways on ``metrics.CACHES``: a 304 is a hit
    and a full answer is a miss, which is what tells an operator reading a
    rising mean duration whether the build got slower or the validators
    stopped revalidating.

    The 304 carries the same ``Vary: Accept-Encoding`` the 200 it stands in for
    carries, which :func:`recoverage.ui._not_modified` already sent: every body
    here is content-negotiated, and a shared cache that keyed this resource
    without that header would hand a brotli body to a client that asked for
    none.
    """
    if snap is None:
        return None
    etag = safe_etag(snap[0], *parts)
    if _if_none_match_matches(_header("If-None-Match", ""), etag):
        metrics.CACHES.hit(metrics.REVALIDATION_CACHE)
        raise HTTPResponse(
            status=304,
            headers={
                "ETag": etag,
                "Vary": "Accept-Encoding",
                "Cache-Control": CACHE_REVALIDATE,
            },
        )
    metrics.CACHES.miss(metrics.REVALIDATION_CACHE)
    return etag


#: `functions.markerType` values that name data, not a function (rebrew ADR 023
#: widened the set past GLOBAL/DATA).  ONE definition: the SPA function list,
#: the Potato function list, and the by-status counts all filter on it, and
#: three copies of the literal is three chances to disagree.
#:
#: Read off rebrew's ``DATA_KINDS`` rather than re-spelled, because that
#: constant is rebrew's declared single home for the set and rebrew says so
#: next to it ("do not re-spell the tuple at call sites").  A copy here was
#: correct at the moment it was written and silently wrong the day rebrew
#: widened the marker vocabulary again: ``/stats``' ``by_status`` would then
#: count a new data marker as a function, while ``summary.totalFunctions`` —
#: derived by rebrew from ``FUNCTION_MARKERS``, and served in the same
#: response — would not, so one payload would answer "how many functions" two
#: ways.  Sorted, so the name is stable in a traceback; a set would answer the
#: same and read worse.
DATA_MARKER_TYPES: tuple[str, ...] = tuple(sorted(DATA_KINDS))

#: The ``storage_kind`` vocabulary :func:`global_json` serves, read off
#: rebrew's ``DATA_STORAGE_KINDS`` rather than re-spelled, so a kind rebrew
#: adds is served the day it lands instead of only after a panel here catches
#: up.  The panels' label maps are this package's spelling choice (which
#: kinds earn a word beside "Global variable"), so they stay local: a kind
#: outside ``STORAGE_KIND_LABELS`` reads as the default label there, and
#: ``tests/test_potato.py`` / ``tests/test_server.py`` pin that every kind
#: rebrew validates is either labelled or deliberately the default, so a new
#: kind fails a test instead of silently inheriting one.
DATA_STORAGE_KIND_TYPES: tuple[str, ...] = tuple(sorted(DATA_STORAGE_KINDS))

#: ``storage_kind`` -> panel label for the kinds that are not plain globals.
#: ``object`` (rebrew's ordinary data symbol) is deliberately absent: it is
#: the default, and naming it here would only restate the fallback both
#: panels take.  Every other kind rebrew validates has a row, pinned by the
#: vocabulary tests beside :data:`DATA_STORAGE_KIND_TYPES`.
STORAGE_KIND_LABELS: Mapping[str, str] = MappingProxyType(
    {
        "import": "Import pointer",
        "span": "Layout span",
        "literal": "Compiler literal",
        "alias": "Storage view",
    }
)

#: Same membership as DATA_MARKER_TYPES, as a set for the per-row predicate
#: below: ``in`` on a 4-tuple is a linear scan, and ``function_rows`` runs it
#: once per function on every snapshot build.
_DATA_MARKER_SET: frozenset[str] = frozenset(DATA_MARKER_TYPES)


def _is_data_marker(fn: Any) -> bool:
    """Whether *fn* names data rather than a function.

    The predicate replaces `NOT_DATA_MARKER_SQL`.  An unknown marker type is a
    function, exactly as rebrew's ``NOT NULL DEFAULT 'FUNCTION'`` says: the
    stored marker crosses the TOML boundary as text, so an absent one arrives
    as ``""`` and lands on the function side, which is the same verdict the
    SQL's ``markerType IS NULL OR`` arm gave a nullable column.

    That is the complement of rebrew's ``FUNCTION_MARKERS`` rule only over
    rebrew's VALID_MARKERS; outside it the two disagree on purpose, and the
    disagreement is this package's.  rebrew's ``function_stats`` counts a row
    as a function when its marker is in ``FUNCTION_MARKERS``, so a NULL or
    out-of-vocabulary marker is dropped from ``summary.totalFunctions`` and
    kept here.  Recoverage keeps it because the SQL did (an unmarked row used
    to vanish from the function lists entirely, which is a worse wrong answer
    than a row counted that the producer did not count).  The two numbers are
    therefore not the same quantity and are not formatted as though they were;
    rebrew's writer validates every marker against ``VALID_MARKERS``, so a
    document that parses can only reach the disagreement through an absent one.
    """
    return fn.markerType in _DATA_MARKER_SET


#: The canonical spelling of a function's STATUS, read off rebrew's own
#: normalizer rather than a second spelling of the rule.
#:
#: rebrew's reader used to be the one place that decided what a status IS:
#: its ``_derive_function_stats`` runs ``canonical_status`` (upper-case + trim
#: + the ``NEAR_MATCH`` alias) before counting, and ``summary.totalFunctions``
#: served in this package's ``/stats`` is that derivation.  Recaverage's own
#: consumers — ``by_status``, the ``?status=`` filter on both function lists,
#: and the wire ``status`` field — compared the RAW document spelling
#: instead, so a hand-edited or legacy ``exact`` / `` near_match `` counted
#: under its literal key in ``by_status``, was unreachable through
#: ``?status=EXACT`` (which validates against the canonical vocabulary and
#: 400s anything else), and disagreed with the ``EXACT`` bucket the same
#: payload's ``summary`` reported.  One status field, two counting rules, in
#: one response.
#:
#: The canonical spelling is therefore the only spelling this package reads,
#: compares or serves.  Every consumer of ``Function.status`` goes through
#: this helper, not through the attribute.
def canonical_fn_status(fn: Function) -> str:
    """The canonical STATUS of *fn* (``"UNKNOWN"`` for an absent one).

    Never ``""``: an absent status is ``UNKNOWN``, the spelling the rest of the
    package uses for it (rebrew's writer, its reader, and the ``?status=``
    vocabulary alike).  A whitespace-only stored status folds the same way,
    because ``canonical_status`` folds it to ``""`` and ``"" or`` here is the
    ``UNKNOWN``.
    """
    return canonical_status(fn.status) or "UNKNOWN"


#: Cell states folded into each BYTE bucket :func:`section_summary` sums, read
#: off rebrew's own fold rather than spelled out here.  The served cell COUNTS
#: are rebrew's too (``Section.bucket_counts``, read by :func:`bucket_row`);
#: the byte side needed the same states named, because ``Section.buckets`` is
#: keyed by cell STATE and the states sharing a bucket have to be grouped before
#: their bytes are summed.  A second hand-written copy of that grouping was a
#: vocabulary this package silently drifted from: a state rebrew added was
#: absent here, so it contributed no bytes to a counted bucket while
#: ``Section.covered_bytes`` still counted it, and the served byte figures
#: stopped reconciling with no error anywhere.  Reading the owner makes that
#: state unreachable — a rebrew that renames the mapping fails this import
#: loudly, where the copy failed quietly.
#: ``BUCKET_OF_STATE`` is underscore-named on rebrew's side and is read
#: deliberately: it is the one place the fold exists, and
#: ``tests/test_server.py`` (``TestBucketReconciliation``) pins what it holds
#: against a literal written in the test.
_BUCKET_FOLD: dict[str, tuple[str, ...]] = {
    bucket: tuple(state for state, _ in grouped)
    for bucket, grouped in itertools.groupby(
        sorted(BUCKET_OF_STATE.items(), key=lambda pair: (pair[1], pair[0])),
        key=itemgetter(1),
    )
}
#: The states rebrew's fold leaves to the ``other`` catch-all: every known
#: state ``BUCKET_OF_STATE`` does not name.  The catch-all is the else-arm of
#: rebrew's own ``_bucket_counts`` (``BUCKET_OF_STATE.get(state, "other")``),
#: so reading it off the same source keeps the byte fold and the cell-count
#: fold in step by construction rather than by a second hand-written copy.
#: Without it, ``Section.covered_bytes`` (total-minus-``none``) counted
#: ``drift``/``compile_error`` bytes while no named byte bucket summed them,
#: so the served byte figures could not reconcile with ``coveredBytes``.
#: ``tests/test_server.py`` (``TestBucketReconciliation``) pins the
#: membership here against the same literal it writes down for the fold.
_OTHER_BUCKET_STATES: frozenset[str] = frozenset(KNOWN_CELL_STATES - set(BUCKET_OF_STATE))
#: The buckets ``section_summary`` reports a count and a byte sum for.  The
#: other five (``data``, ``thunk``, ``none``, ``proven``, ``size_mismatch``)
#: contribute covered bytes and nothing else, which is why the summary carries
#: no key for them.  This is the served shape rather than a vocabulary, so it
#: is spelled out here rather than read: which buckets get a response key is
#: this package's decision, and adding one to a released payload is a change
#: the release notes have to make.
_SUMMARY_COUNTED_BUCKETS: tuple[str, ...] = ("exact", "reloc", "near_match", "stub", "padding")


def section_wire_row(target: str, name: str, sec: Any) -> dict[str, Any]:
    """One section's wire row, as /data and the ops map reply spell it."""
    # The int fields take _plain like function_json's VA arm: a document int
    # past the digit limit raises out of the caller's json.dumps, taking
    # /data (and the ops map reply) down instead of reading as null.
    return {
        "target": target,
        "name": name,
        "va": _plain(sec.va),
        "size": _plain(sec.size),
        "fileOffset": _plain(sec.file_offset),
        "unitBytes": _plain(sec.unit_bytes),
        "columns": _plain(sec.columns),
    }


def bucket_row(section: Any) -> dict[str, Any]:
    """The short-key bucket dict served by /stats, /data and Potato Mode.

    ONE definition so the response shapes cannot drift, and a copy of what
    rebrew derived at load (``Section.bucket_counts``, the same fold under
    rebrew's name) rather than a second walk of the cells: the counts are
    CELL counts, byte-identical to what the materialized ``section_cell_stats``
    table carried, and that table was dropped from the coverage format for the
    reason this reader does not re-derive them either.  Measured on a 40k-cell
    ``.text``: 2.3 ms to walk the cells against 1 us to copy the derived
    counts, once per section per /stats, /data and Potato render.

    ``dict()`` and not the mapping proxy itself, because the served dict is
    splatted into a response payload and a caller that mutates it must not be
    editing the snapshot.  ``other`` is the producer's catch-all
    (compile_error, extract_error, invalid_va, missing_file, missing_size,
    skip, unknown and the data drift/displaced/unchecked verdicts), so total_cells still
    reconciles with the bucket sum.
    """
    return dict(section.bucket_counts)


def library_keys(snap: CoverageSnapshot) -> frozenset[str]:
    """The cell ``functions`` spellings of every ``markerType = "LIBRARY"`` row.

    rebrew writes no ``library`` cell state: identified library code is the
    function row's ``markerType``. A cell names its functions by ``vaStart``
    (an older document by name), so both spellings are keys.
    """

    def build() -> frozenset[str]:
        return frozenset(
            key
            for fn in snap.functions
            if fn.markerType == "LIBRARY"
            for key in (fn.vaStart, fn.name)
            if key
        )

    return _snapshot_index(snap, "library_keys", build)


def painted_state(cell: Cell, library: frozenset[str]) -> str:
    """The state the dashboard paints *cell* as: ``library`` when it names a LIBRARY row."""
    # The empty-library arm is the common case (cells_json defaults to it and
    # a target with no LIBRARY rows passes it): `isdisjoint` still iterates
    # the cell's functions to answer False, per cell, over every cell served.
    # A nameless cell answers the same way (`isdisjoint(())` is False), so
    # its truthiness test replaces the call per cell, as in
    # `painted_bucket_row`.
    return (
        "library"
        if library and cell.functions and not library.isdisjoint(cell.functions)
        else cell.state
    )


# ── Per-section cell-walk memos ────────────────────────────────────
#
# Two pure functions of one frozen ``Section`` walk every cell to answer:
# the painted bucket counts (the LIBRARY arm of :func:`painted_bucket_row`)
# and the carried function-name count behind ``totalFunctions``.  Both were
# re-walked on every cold ``/data`` / ``/stats`` / Potato stats build — the
# same 40k-cell walk several times per rebuild, for numbers that cannot
# change while the section object lives, since rebrew's ``Section`` is
# frozen.  Memoized here, keyed by the section's identity and holding the
# section itself in each entry — the pinning that makes ``id()`` a sound
# key, as in :data:`_SNAPSHOT_INDEX`.  Bounded like the other per-snapshot
# memos (``metrics.evict_oldest``): a section set is a handful per snapshot, so
# the caps hold two snapshots' worth with room to spare and drop the rest
# oldest-first rather than growing for the life of the process.
_PAINTED_BUCKET_LOCK = threading.Lock()
_PAINTED_BUCKET_CACHE: dict[tuple[int, frozenset[str]], tuple[Any, dict[str, Any]]] = {}
_PAINTED_BUCKET_MAX = 64
_SECTION_FN_COUNT_LOCK = threading.Lock()
_SECTION_FN_COUNT_CACHE: dict[int, tuple[Any, int]] = {}
_SECTION_FN_COUNT_MAX = 64


def _section_function_name_count(section: Any) -> int:
    """``len(cell.functions)`` summed over the section's non-``none`` cells.

    The ``totalFunctions`` walk of :func:`section_summary`, memoized per
    section identity (see the memo note above).  The ``cell.functions``
    truthiness guard before ``len()`` is the same sum without the call per
    nameless cell (~20% of this walk measured on 40k cells).
    """
    key = id(section)
    with _SECTION_FN_COUNT_LOCK:
        hit = _SECTION_FN_COUNT_CACHE.get(key)
        if hit is not None and hit[0] is section:
            metrics.touch(_SECTION_FN_COUNT_CACHE, key)
            return hit[1]
    total = sum(
        len(cell.functions) for cell in section.cells if cell.state != "none" and cell.functions
    )
    with _SECTION_FN_COUNT_LOCK:
        filed = _SECTION_FN_COUNT_CACHE.get(key)
        if filed is not None and filed[0] is section:
            return filed[1]
        metrics.evict_oldest(_SECTION_FN_COUNT_CACHE, _SECTION_FN_COUNT_MAX)
        _SECTION_FN_COUNT_CACHE[key] = (section, total)
    return total


def painted_bucket_row(section: Any, library: frozenset[str]) -> dict[str, Any]:
    """:func:`bucket_row` as the dashboard paints it: LIBRARY cells under ``library``.

    A cell naming a LIBRARY row moves from its verdict's bucket (rebrew's
    ``BUCKET_OF_STATE`` fold) to ``library``, so a pill's count is the cells the
    map paints under it. The ops replies keep :func:`bucket_row`.

    The library arm walks every cell once per (section, library set): on a
    40k-cell ``.text`` that walk is ~1 ms, paid by every cold ``/data`` build,
    every ``/stats`` build and every Potato stats build, all for a pure
    function of one frozen snapshot.  Memoized per section identity like the
    snapshot indices beside it below; the section object is pinned by the
    entry, so its ``id()`` cannot be reused while the entry lives (the
    soundness argument :func:`_snapshot_index` already relies on).
    """
    if not library:
        counts = bucket_row(section)
        counts["library"] = 0
        return counts
    key = (id(section), library)
    with _PAINTED_BUCKET_LOCK:
        hit = _PAINTED_BUCKET_CACHE.get(key)
        if hit is not None and hit[0] is section:
            metrics.touch(_PAINTED_BUCKET_CACHE, key)
            return dict(hit[1])
    counts = bucket_row(section)
    counts["library"] = 0
    # `cell.functions` first: most cells name no function, and
    # `isdisjoint(())` answers False at the cost of the call — the
    # truthiness test is the same answer for free.  The fold's `.get`
    # is bound once for the walk, as in `_name_index`'s build.
    bucket_of = BUCKET_OF_STATE.get
    for cell in section.cells:
        if cell.state == "library" or (cell.functions and not library.isdisjoint(cell.functions)):
            counts[bucket_of(cell.state, "other")] -= 1
            counts["library"] += 1
    with _PAINTED_BUCKET_LOCK:
        # A concurrent build may have filed first; keep its entry.
        filed = _PAINTED_BUCKET_CACHE.get(key)
        if filed is not None and filed[0] is section:
            return dict(filed[1])
        metrics.evict_oldest(_PAINTED_BUCKET_CACHE, _PAINTED_BUCKET_MAX)
        _PAINTED_BUCKET_CACHE[key] = (section, dict(counts))
    return counts


def section_summary(section: Any) -> dict[str, Any]:
    """One non-``.text`` section's figures, in the keys of :func:`_summary`, for Potato.

    Rebuilt rather than read, because the TOML format stores facts: every field
    here is a count or a byte sum over the section's own cells, which is
    exactly how the producer computed it.  The counts come from rebrew's
    ``Section.bucket_counts``; the byte sums re-bucket rebrew's ``Section
    .buckets``, which is keyed by cell STATE, through :data:`_BUCKET_FOLD`,
    because no derived field carries a per-bucket byte total and the grouping
    itself is rebrew's.  The walk this replaces cost 5.8 ms on a 40k-cell
    section against 1.8 ms here.

    ``coveredBytes`` is ``Section.covered_bytes``, the reader's own
    total-minus-``none``; ``totalFunctions`` still walks the cells, because it
    counts the function NAMES they carry and no derived field holds it.
    Non-``none`` cells only, which is the ``totalFunctions`` the progress bars
    divide by.
    """
    counts_of = section.bucket_counts
    bytes_of_state = section.buckets
    # Byte sums clamp at zero, as in `section_stats`: inverted cells
    # (end < start) in a hostile document sum negative per state.
    sizes = {
        bucket: max(0, sum(bytes_of_state.get(state, 0) for state in _BUCKET_FOLD[bucket]))
        for bucket in _SUMMARY_COUNTED_BUCKETS
    }
    other_bytes = max(0, sum(bytes_of_state.get(state, 0) for state in _OTHER_BUCKET_STATES))
    counts = {bucket: counts_of[bucket] for bucket in _SUMMARY_COUNTED_BUCKETS}
    total_functions = _section_function_name_count(section)
    # Byte sums past ``json``'s spellable digit bound serve as ``None``
    # (see ``section_stats``); the counts are ``len``-bounded and pass
    # ``_plain`` unchanged.  Potato reads the byte fields through guards
    # that already treat ``None`` as no figure.
    return _plain(
        {
            "exactMatches": counts["exact"],
            "relocMatches": counts["reloc"],
            "nearMatchCount": counts["near_match"],
            "stubCount": counts["stub"],
            "paddingCount": counts["padding"],
            "exactBytes": sizes["exact"],
            "relocBytes": sizes["reloc"],
            "nearMatchBytes": sizes["near_match"],
            "stubBytes": sizes["stub"],
            "paddingBytes": sizes["padding"],
            "otherBytes": other_bytes,
            "coveredBytes": max(0, section.covered_bytes),
            "totalFunctions": total_functions,
            "size": max(0, section.size),
        }
    )


def _summary(snap: CoverageSnapshot) -> dict[str, Any]:
    """The ``summary`` blob, rebuilt from the snapshot.

    The TOML writer stores the facts and drops the blob, because every number
    in it is a pure function of the cells and functions beside it.  It holds
    the ``.text`` grid figures only: section names come from the binary, so an
    entry per section under its own name could collide with a key here
    (D-engines10-701).  Per-section figures are ``/stats`` ``sections``; Potato
    builds :func:`section_summary` for the section it draws.

    The `.text` byte figures are read off the section rather than recomputed
    here: ``Section.__post_init__`` already folds the cells into ``buckets`` and
    ``covered_bytes``, and folding them a second time (with the ``"none"`` rule
    spelled out as a literal a third time) is a copy that moves when rebrew's
    cell-state vocabulary moves, and it moved silently — this blob and the
    ``sections[".text"].covered_bytes`` of the same ``/data`` response are two
    answers to one question.  ``textSize`` stays the section's DECLARED size,
    not its cell bytes, because that is the denominator the producer used and
    the number the served key has always carried.
    """

    def build() -> dict[str, Any]:
        stats = snap.function_stats
        by_status = stats["by_status"]
        text = snap.sections.get(".text")
        # Negative byte figures clamp at zero, as in `section_stats`: a
        # hostile document's inverted cells or negative declared size must
        # not serve negative byte counts beside a floored 0.0 percent.
        text_size = text.size if text is not None and text.size > 0 else 0
        # `Section.buckets` is the reader's own bytes-per-state over the .text
        # cells, and `Section.covered_bytes` its total-minus-`none`; walking the
        # cells here to arrive at the same two numbers was 1.5 ms of every /stats,
        # /data and Potato render on a 40k-cell target.
        text_buckets: Mapping[str, int] = text.buckets if text is not None else {}
        covered = max(0, text.covered_bytes) if text is not None else 0
        matched = sum(count for status, count in by_status.items() if status in MATCHED_STATUSES)
        # ``_plain`` at this one mouth settles every figure (counts, byte
        # sums and the declared size alike) to its wire spelling: a byte
        # sum past ``json``'s digit bound serves as ``None`` here as in
        # ``section_wire_row``, so ``/stats``, ``/data`` and the CLI/ops
        # consumers of this dict never raise out of an encoder.
        return _plain(
            {
                "totalFunctions": stats["total"],
                "matchedFunctions": matched,
                "exactMatches": by_status.get("EXACT", 0),
                "relocMatches": by_status.get("RELOC", 0),
                "nearMatchCount": by_status.get("NEAR_MATCHING", 0),
                "stubCount": by_status.get("STUB", 0),
                "coveredBytes": covered,
                "paddingBytes": max(0, text_buckets.get("padding", 0)),
                "dataBytes": max(0, text_buckets.get("data", 0)),
                "thunkBytes": max(0, text_buckets.get("thunk", 0)),
                "coveragePercent": coverage_pct(covered, text_size),
                "textSize": text_size,
            }
        )

    # Copy out: the memo is process-shared, so handing back the cached dict
    # lets any caller mutate the figures every other concurrent holder then
    # reads (same rule as :func:`_get_targets_config`'s copy-out).  The copy
    # is twelve scalars; ``section_stats`` and ``load_metadata`` embed the
    # result in payloads whose builders treat it as their own.
    return dict(_snapshot_index(snap, "summary", build))


def section_stats(snap: CoverageSnapshot, *, painted: bool = False) -> dict[str, Any]:
    """Byte-based per-section stats + summary + by_status for *snap*.

    ONE implementation shared by the ``/api/targets/<target>/stats`` endpoint
    and the ``recoverage stats`` CLI.  The summary parse, the per-section bucket
    loop, the section-size lookup, and the by-status count were copy-pasted in
    both (and drifted twice — cell-count vs byte-based, covered_bytes presence,
    key names); this is the single source of truth.

    A section with no cells is absent from ``sections``, which is the shape the
    old ``GROUP BY section_name`` produced: a section row the catalog built
    without any cell is a section with nothing to report, not one reporting
    zero coverage over its whole size.

    *painted* counts cells as the dashboard paints them (:func:`painted_bucket_row`);
    the ops replies and the CLI keep rebrew's buckets.
    """
    # One resolution for the whole response: `library_keys` is memoized per
    # snapshot, but every call still takes the snapshot-index lock, so
    # resolving it inside the per-section loop paid that per section to
    # fetch the one frozenset every section shares.
    painted_library = library_keys(snap) if painted else frozenset()
    sections: dict[str, Any] = {}
    for name, section in snap.sections.items():
        if not section.cell_count:
            continue
        buckets = painted_bucket_row(section, painted_library) if painted else bucket_row(section)
        # PROVEN is a semantic-equivalence promotion, so it counts as matched
        # HERE only; rebrew's catalog grid counts byte-identical EXACT/RELOC
        # alone, so this number is not the grid's matchedFunctions.
        matched = buckets["exact"] + buckets["reloc"] + buckets["proven"]
        covered = max(0, section.covered_bytes)
        # Missing cells are uncovered bytes, not a smaller coverage denominator.
        # A hostile document can carry a negative declared size or inverted
        # cells (end < start), whose byte sums go negative; a byte count
        # served negative is wrong on every surface that prints it, so the
        # denominator and the declared size clamp at zero here.
        total = max(0, section.size if section.size > 0 else sum(section.buckets.values()))
        sections[name] = {
            **buckets,
            "matched": matched,
            # The byte figures are a sum over cells (or one declared size):
            # ten cells of 10**4299 bytes sum past the 4300 digits
            # ``json.dumps`` spells, so ``covered``/``total`` past that
            # bound are ``_plain``'s ``None`` here as they already are in
            # ``section_wire_row`` -- an unspellable figure serves as no
            # figure on every consumer of this dict (``/stats``, the CLI,
            # the ops replies), never a ``ValueError`` out of the encoder.
            "covered_bytes": _plain(covered),
            "total_bytes": _plain(total),
            "coverage_pct": coverage_pct(covered, total),
            # The section row's declared size, which the schema allowed to be
            # NULL (.bss carries no file extent).  A section of unknown size
            # has zero known bytes, same treatment as the byte sums above.
            "size_bytes": _plain(max(0, section.size)),
        }

    # Function counts by status.  The data-marker rows (DATA_MARKER_TYPES) live
    # in the functions array but are data, not functions — exclude them, from
    # the same memoized set both function lists read (`function_rows`), so the
    # counts and the two surfaces that page them cannot disagree about which
    # rows are functions.
    def by_status_build() -> dict[str, int]:
        by_status: dict[str, int] = {}
        for fn in function_rows(snap):
            # The canonical spelling, the same one rebrew's reader counts under
            # and `api._FUNCTION_STATUSES` filters on: `canonical_fn_status`
            # decides what a status IS, so a stored `exact` counts under `EXACT`
            # and is selectable through `?status=EXACT`, instead of filing a
            # bucket the same payload's `summary` reports differently.
            key = canonical_fn_status(fn)
            by_status[key] = by_status.get(key, 0) + 1
        return by_status

    by_status = _snapshot_index(snap, "functions_by_status", by_status_build)

    return {"summary": _summary(snap), "sections": sections, "by_status": dict(by_status)}


# ── Path helpers ───────────────────────────────────────────────────


_ASSETS_DIR: Path | None = None
_ASSETS_DIR_LOCK = threading.Lock()


def assets_dir() -> Path:
    """The UI files, which ship as package data inside the recoverage package.

    Computed once, on first call: ``Path(__file__).parent`` names the
    package the module was loaded from, and resolving it per call paid a
    ``resolve()`` syscall chain (17 us measured) on every static-asset
    request and every shell build. The unresolved spelling differs only
    for a symlinked package location, where it names the same directory
    through the link — every consumer joins a file name under it and
    opens it, which the OS follows either way. First-call computation,
    not a module-level constant, because ``Path`` is a lazy import here
    and a module statement reading it resolves the import eagerly
    (TID255). The publish is double-checked under a lock: a mounted
    WSGI app has no ``serve`` warmup, so a herd of first requests can
    all read the unset memo between the check and the assignment, and
    each would publish (and return) its own ``Path`` object.
    """
    global _ASSETS_DIR
    assets = _ASSETS_DIR
    if assets is None:
        with _ASSETS_DIR_LOCK:
            assets = _ASSETS_DIR
            if assets is None:
                assets = Path(__file__).parent / "assets"
                _ASSETS_DIR = assets
    return assets


# ── DLL loading ────────────────────────────────────────────────────

DLL_DATA: dict[str, bytes | None] = {}
DLL_LOCK = threading.Lock()
#: Config and portable-document fingerprints for the current binary cache.
#: Portable path edits must retire both cached bytes and cached refusals.
_DllSourceKey = tuple[tuple[int, int, int, int, int] | None, tuple[int, int] | None]
_DLL_CONFIG_MTIME: _DllSourceKey | None = None
#: ``(mtime_ns, size, ino)`` of the binary each DLL_DATA entry was read from.
#: An entry with no entry here was filed stamp-less (a stat that failed when
#: it was read, or a test filling the memo directly): such an entry names no
#: file version, so a concrete later stamp invalidates it and forces a
#: reload rather than serving bytes of unknown provenance forever.
_DLL_STAMPS: dict[str, tuple[int, int, int, int, int]] = {}


def _stamp_current(target: str, stamp: tuple[int, int, int, int, int] | None) -> bool:
    """Whether DLL_DATA's entry for *target* still describes the binary at *stamp*.

    Only a DIFFERENT stamp invalidates.  A binary that cannot be stat'ed (a
    build holding it, a path briefly gone) reads as None, and dropping a good
    entry for that would trade the cached bytes for a transient failure, so a
    None *stamp* keeps any entry.  A stamp-less entry (no recorded stamp) is
    kept only while the answer is still stamp-less: once a concrete stamp
    exists, the entry's bytes may predate the file that stamp names, so it
    is not current and the caller reloads.  Caller holds DLL_LOCK.
    """
    recorded = _DLL_STAMPS.get(target)
    return stamp is None or recorded == stamp


def _dll_install_wins(
    target: str,
    stamp: tuple[int, int, int, int, int] | None,
    current: tuple[int, int, int, int, int] | None,
) -> bool:
    """Whether a load carrying *stamp* may replace *target*'s memo entry.

    Caller holds DLL_LOCK; *current* is the file's stamp re-read under
    the lock at install time.  A loader whose read straddled a
    rebuild-by-rename resolved against the previous file version, and
    installing over the entry the fresher loader just filed regresses
    the memo to those older bytes (stamp-less, immortal stale bytes
    after a stat blip) — the check-then-install every sibling memo
    refuses with first-wins (``api._store_function_body``,
    :func:`_snapshot_index`).  Stamp tuples order nothing, so the loser
    is identified by currency instead: an install wins only when the
    version it read is verifiably still the file's version
    (``stamp == current``), which admits the sequential replacement —
    one loader, file replaced between requests, its fresh stamp is
    current — and refuses the straddling one, whose stamp the replace
    has already superseded.  The loser hands its bytes back uncached
    and the next load converges.  A cold install (no filed entry) wins
    as before, stamp or not: there is nothing to regress.
    """
    if target not in DLL_DATA:
        return True
    return stamp is not None and stamp == current


def binary_stamp(target: str) -> tuple[int, int, int, int, int] | None:
    """``(mtime_ns, size, ino, ctime_ns, dev)`` of *target*'s binary, None without one.

    The binary is an input of ``/asm``, ``/bytes`` and Potato's panels that no
    coverage document carries: a data-section edit leaves every rebuilt
    document byte-identical, so the content-keyed change token never moves.
    The stat is what keys the byte memo, the disassembly memo and those
    routes' validators on the binary itself.  The device rides beside the
    inode (per-device numbering) and the inode arm falls back to the path
    spelling where ``st_ino`` is 0 (Windows): see
    :func:`recoverage._paths.stat_identity`.
    """
    return _binary_stamp_at(find_dll_path(target))


def _binary_stamp_at(path: Path | None) -> tuple[int, int, int, int, int] | None:
    """Stat *path* into a binary stamp, None when there is no file to stat.

    :func:`binary_stamp` and :func:`load_dll` both resolve the target's
    binary path and stat it; calling the public wrapper from the loader
    resolved the path twice per request (a config stat plus a
    ``Path.resolve()`` each time), so the loader reuses the path it already
    holds through this helper instead.
    """
    if path is None:
        return None
    try:
        st = path.stat()
    except (OSError, ValueError) as exc:
        # A failed stat must not read as "no binary": callers key memos and
        # validators on this stamp, and a None from a transient failure is
        # indistinguishable from absent. Say so on the log (deciding nothing),
        # the way devserver's undecided bind arms do, rather than letting a
        # later verdict read the fallback as a resolution.
        _log.warning(
            "binary stamp for %s undecided (%s: %s); deciding nothing, "
            "treating the binary as unstamped for this read",
            _log_safe(str(path)),
            type(exc).__name__,
            _log_safe(str(exc)),
            extra=metrics.log_fields(event="binary_stamp_undecided", error=type(exc).__name__),
        )
        return None
    return (
        st.st_mtime_ns,
        st.st_size,
        stat_identity(st, str(path)),
        st.st_ctime_ns,
        st.st_dev,
    )


_MAX_DLL_SIZE = 512 * 1024 * 1024  # 512 MiB — reject unreasonably large binaries
#: Chunk size for the bounded binary read in :func:`load_dll`: the total
#: read is capped at ``_MAX_DLL_SIZE + 1``, so the reader never materialises
#: more than one byte past the cap, whatever the file does between the stat
#: and the read.  The DLL-refusal log lines also size files in MiB through
#: the same unit: ``size >> 20`` floors, so a 512 MiB-plus-one-byte file
#: would log as "512 MiB exceeds 512 MiB limit"; the ceil form is inline.
_DLL_READ_CHUNK = 1024 * 1024
# Bound DLL_DATA entries: only configured targets are valid keys
# (resolve_targets), so entries for unknown targets are dropped, and the
# memo never outgrows the configured-target set it derives from.
_DLL_DATA_MAX = 64


_TOML_CONFIG_CACHE: dict[str, Any] | None = None
#: Key for :data:`_RESOLVED_TARGETS_CACHE`: the config stat and the
#: coverage-document snapshot, the two inputs of the merge, so the memo
#: self-invalidates on either.  The document half the rebuild broadcast
#: already covered; the config half nothing did (see :func:`resolve_targets`).
_ResolvedTargetsKey = tuple[tuple[int, int, int, int, int] | None, tuple[int, int] | None]
_RESOLVED_TARGETS_CACHE: tuple[_ResolvedTargetsKey, list[dict[str, str]]] | None = None
_RESOLVED_TARGETS_CACHE_LOCK = threading.RLock()


_log = logging.getLogger("recoverage")

#: Alias so the request path's own spelling keeps one name while the
#: definition lives in the leaf every level can import
#: (:func:`recoverage.logging_setup.log_safe`).
_log_safe = _ls_log_safe


def peer_label() -> str:
    """The requesting peer, escaped for a log line, ``unknown peer`` without one.

    ``REMOTE_ADDR`` is peer-supplied only through a proxy, but a raw value in
    a log line can carry control bytes either way, so it goes through
    :func:`_log_safe` like every other request log argument.  One definition
    for the label every request-path record names its peer by, so a log line
    and the ``peer`` field beside it cannot spell it two ways.
    """
    return _log_safe(request.environ.get("REMOTE_ADDR", "") or "unknown peer")


#: Name of the record attribute carrying the structured fields, read by
#: ``logging_setup.StructuredFormatter`` and ignored by a plain one.  ONE name, so the
#: writer (here and ``metrics.regen_log_fields``, the lifecycle fields the
#: regen pipeline writes) and the reader (the formatter) cannot drift apart.
#: The constant lives in ``metrics`` rather than here because the regen
#: pipeline has a second writer that is not a request path and ``metrics`` is a
#: leaf every module can import.
LOG_FIELDS_ATTR = _LOG_FIELDS_ATTR


def request_log_fields(
    status: int,
    duration_ms: float | None = None,
    **fields: object,
) -> dict[str, dict[str, object]]:
    """The ``extra=`` for a record about the request being served.

    The request id is the pivot from a log line to a client, but on its own it
    only says WHICH request; an operator pivoting from a metric anomaly ("three
    slow reads on /data", "a 5xx in the status buckets") has to read the
    rendered message to learn the method, path, status and duration, and a
    log aggregator cannot index what it has to parse out of prose.  The same
    values ride on the record as named fields, rendered as JSON scalars after
    the message (``logging_setup.StructuredFormatter``), so one grep over the fields
    answers "which requests" without reading a line.

    Untrusted values are escaped exactly as they are in the message, and
    *fields* is for the extra context a particular call site has (a route, a
    target) and is not escaped here: every caller passes literals it owns.
    """
    context: dict[str, object] = {
        "method": _log_safe(request.method),
        "path": _log_safe(request.path),
        "status": status,
    }
    # A non-finite or negative duration is a broken clock read, not a
    # measurement: ``round`` keeps NaN/Infinity, and the structured
    # formatter's ``json.dumps`` would write the non-JSON tokens ``NaN`` /
    # ``Infinity`` into an aggregator field.  Omit it, the same refusal
    # ``metrics.finite_duration`` applies to the latency figures.
    # Through ``metrics.finite_duration``, the one refusal the counters
    # file under: ``math.isfinite`` alone raised on a non-number or an int
    # past float range here, out of every log line a broken clock read
    # reached, taking the line (and its request id) with it.
    finite_ms = metrics.finite_duration(duration_ms) if duration_ms is not None else None
    if finite_ms is not None:
        context["duration_ms"] = round(finite_ms, 1)
    context.update(fields)
    return {LOG_FIELDS_ATTR: context}


_TOML_CACHE_MTIME: tuple[int, int, int, int, int] | None = None

#: The config-read failure this process last reported, or None while the config
#: reads.  Set on the first failure and cleared on the first success, so a
#: config that stays broken logs once rather than once per request: the reason
#: this failure is NOT memoized is that it must be retried (see
#: :func:`_get_targets_config`), and a retry that warned every time would write
#: one line per page load for as long as it stayed broken, which is what
#: teaches an operator to skip the line.  Same rule, and same shape, as
#: ``api._log_targets_fallback`` and ``api._log_health_status``.
_CONFIG_ERROR_LOCK = threading.Lock()
_config_error_reported: str | None = None
#: Decision order for config-read verdicts.  ``_get_targets_config`` decides
#: its verdict (and stamps the next sequence) under the targets lock but
#: emits after releasing it, so two concurrent reads can emit out of
#: decision order: a recovery verdict emitted first, then the stale failure
#: verdict it superseded, which left ``_config_error_reported`` naming a
#: failure the config had already recovered from (and logged a second,
#: spurious recovery on the next good read).  A verdict whose sequence is
#: not newer than the last one applied is dropped before it can move the
#: reported state backwards.
_config_error_seq = 0
_config_error_next = 0


def _next_config_error_seq() -> int:
    """The next config-verdict sequence, stamped at decision time.

    Called under ``_RESOLVED_TARGETS_CACHE_LOCK`` where the verdict is
    decided; the emit that carries it happens after that lock is released,
    so the sequence -- not the emit order -- is what orders verdicts.
    """
    global _config_error_next
    with _CONFIG_ERROR_LOCK:
        _config_error_next += 1
        return _config_error_next


def _log_config_error(reason: str | None, seq: int | None = None) -> None:
    """Log the config read moving into failure and back out of it.

    ``reason`` is the failure text (escaped), or None on a successful read.
    Both the report and the recovery are wanted: the recovery says the operator
    does not have to go looking for whether the dashboard is still degraded.
    ``seq`` is the decision sequence from :func:`_next_config_error_seq` (or
    None for a verdict decided at emit time, which takes the newest); a
    verdict older than the last one applied is stale and dropped.
    """
    global _config_error_reported, _config_error_seq, _config_error_next
    with _CONFIG_ERROR_LOCK:
        if seq is None:
            _config_error_next += 1
            seq = _config_error_next
        if seq <= _config_error_seq:
            return
        _config_error_seq = seq
        previous = _config_error_reported
        if previous == reason:
            return
        _config_error_reported = reason
    if reason is None:
        if previous is not None:
            _log.info(
                "%s read again; project targets are complete",
                CONFIG_NAME,
                extra=metrics.log_fields(event="config_read", status="recovered"),
            )
        return
    if previous is None:
        _log.warning(
            "Failed to load %s: %s",
            CONFIG_NAME,
            reason,
            extra=metrics.log_fields(event="config_read", status="failed", reason=reason),
        )
    else:
        _log.warning(
            "Failed to load %s: %s (was: %s)",
            CONFIG_NAME,
            reason,
            previous,
            extra=metrics.log_fields(event="config_read", status="failed", reason=reason),
        )


def _get_targets_config() -> dict[str, Any]:
    """Load target configuration from rebrew-project.toml (thread-safe, cached).

    Each value's ``filename`` is the target binary resolved against the project
    root ("" when the target configures none), the shape ``_target_filename``
    and ``find_dll_path`` consume.

    Only a SUCCESSFUL read is memoized, and that is the whole invalidation
    story: ``read_config`` raises for an unreadable file as readily as for a
    permanently invalid one — an editor that has written half a config, a
    ``git checkout`` that renamed it, an NFS or permissions blip — and each of
    those is fixed by the file being rewritten.  Caching the failure verdict
    under :func:`_paths.config_fingerprint` pinned the dashboard to "this
    project declares no targets" until the stat happened to move, and nothing
    else clears this cache: ``clear_target_cache`` runs on a rebuild and on
    the broadcast, neither of which an operator who fixed their config has
    waiting.  A same-size edit inside one mtime tick does not move the
    fingerprint at all, so that recovery could be permanent for the life of the
    process, and the symptom reads as healthy: an empty config half of
    ``/api/targets`` with every coverage-derived target still listed.

    So the failure is answered for this call and retried on the next one, which
    costs one ``read_config`` per request while the config is broken and buys
    the correct list the moment the file reads.  The transient/durable split is
    the one :func:`_cache_dll_unavailable` already draws for the binary: what
    is permanent for as long as the file is unreadable is worth a warning, and
    what is about to stop being true is worth a retry.
    """
    global _TOML_CONFIG_CACHE, _TOML_CACHE_MTIME
    root = _project_dir()
    toml_path = root / CONFIG_NAME
    current = config_fingerprint(root)
    # The read itself stays under the lock: it is the single-flight that
    # keeps a cold herd from parsing the same file once per thread.  Only
    # the transition LOG moves outside it — _log_config_error releases its
    # own lock before emitting, but emitting it here, under this lock,
    # still held the config/target memos (and every binary_stamp reader)
    # behind a log handler's I/O.  The outcome and its reason are decided
    # under the lock and reported after it, so the log-once rule is kept
    # by _log_config_error's own compare under its lock, not by this one.
    log_reason: str | None = None
    with _RESOLVED_TARGETS_CACHE_LOCK:
        # Stamp the verdict's sequence where it is decided, under this lock:
        # the emit after the block can be overtaken by a newer read's emit,
        # and _log_config_error drops a verdict that is no longer newest.
        log_seq = _next_config_error_seq()
        if current is not None and _TOML_CONFIG_CACHE is not None and current == _TOML_CACHE_MTIME:
            result = _TOML_CONFIG_CACHE
        else:
            try:
                config = read_config(root)
            except (WorkspaceConfigError, WorkspaceNotFound) as exc:
                # A present file that is not readable UTF-8 TOML. The shared
                # reader raises rather than returning {}: the defaults that
                # would fill in name a different workspace. Targets contributed
                # by the file are dropped; an explicit RECOVERAGE_SNAPSHOTS still serves.
                log_reason = _log_safe(str(exc))
                result = {}
            else:
                if toml_path.is_file() and not config:
                    # A present file that parses to nothing names no targets. This one
                    # IS memoized: it read successfully, and an empty document stays
                    # empty until it is rewritten, which moves the stat.
                    log_reason = "unreadable or invalid TOML"
                result = {}
                for tid, entry in targets_table(config).items():
                    binary = target_binary(root, entry)
                    result[tid] = {"filename": str(binary) if binary is not None else ""}
                if current is not None:
                    _TOML_CONFIG_CACHE = result
                    _TOML_CACHE_MTIME = current
    # Emitted outside the lock on purpose: logging is I/O, and a slow handler
    # would stall every resolve_targets behind it. log_seq keeps a slow emit
    # from applying a verdict a newer read already superseded.
    _log_config_error(log_reason, log_seq)
    # Copy out (outer + inner dicts): the memo is process-shared, so handing
    # back the cached object lets any caller mutate the memo every other
    # thread then reads. The copy is small (one entry per target).
    return {tid: dict(info) if isinstance(info, dict) else info for tid, info in result.items()}


def clear_target_cache() -> None:
    """Drop every memo derived from ``rebrew-project.toml``.

    Called on a rebuild and on the rebuild broadcast. A failed config read is
    never memoized, so a caller that fixes the file recovers without this.
    """
    global _DLL_CONFIG_MTIME
    global _EXISTING_SPELLING_GEN
    global _TOML_CACHE_MTIME
    global _TOML_CONFIG_CACHE
    global _RESOLVED_TARGETS_CACHE
    # The config-read verdict is retried rather than memoized (see
    # _get_targets_config), so the next call reports the recovery itself; this
    # only closes a report whose next caller never arrives, so a long-broken
    # config does not leave the operator believing it is still reported.
    _log_config_error(None)
    with _RESOLVED_TARGETS_CACHE_LOCK:
        _TOML_CONFIG_CACHE = None
        _TOML_CACHE_MTIME = None
        _RESOLVED_TARGETS_CACHE = None
    with _FUNCTION_STORE_CACHE_LOCK:
        _FUNCTION_STORE_CACHE.clear()
    with _EXISTING_SPELLING_LOCK:
        _EXISTING_SPELLINGS.clear()
        _EXISTING_SPELLING_GEN += 1
    with DLL_LOCK:
        DLL_DATA.clear()
        _DLL_STAMPS.clear()
        # Same generation reset ``load_dll``'s readers take under this lock:
        # leaving the fingerprint set would let a straddling load read the
        # empty memo as its own generation and re-adopt the pre-clear
        # fingerprint, pinning the cleared dict to the old config.
        _DLL_CONFIG_MTIME = None


def _target_filename(tid: str, t_info: Any) -> str:
    """Binary filename configured for target *tid* (*tid* when unset).

    ONE definition of the defensive shape check used for display names —
    the config loader stores the binary path already resolved against the
    project root ("" when the target configures none), and both target-list
    builders fall back to the id here.
    """
    filename = t_info.get("filename", tid) if isinstance(t_info, dict) else tid
    return filename or tid


def _merge_targets(snapshots: Mapping[str, CoverageSnapshot]) -> list[dict[str, str]]:
    """The merged target list for *snapshots*: config-declared, then built.

    Split out of :func:`resolve_targets` so a caller that has already taken
    the one directory read that answers which documents exist — ``/api/
    targets`` needs the unreadable rows from that same read — merges the
    snapshots it holds instead of paying a second walk for the same state.
    The merge itself is unchanged: config-declared targets first (spelled by
    their configured filename), then every built target the config does not
    already name under a case/NFC fold, in sorted order.
    """
    portable = config.snapshot_override() is not None
    targets_info = {} if portable else _get_targets_config()
    declared = {target_key(tid) for tid in targets_info}
    targets_list = [
        {"id": tid, "name": Path(_target_filename(tid, t_info)).name}
        for tid, t_info in targets_info.items()
    ]
    targets_list += [
        {"id": tid, "name": tid} for tid in sorted(snapshots) if target_key(tid) not in declared
    ]
    return targets_list


def resolve_targets(
    snap: tuple[int, int] | None = None,
) -> list[dict[str, str]]:
    """Resolve available targets from the coverage source + config.

    Config-declared targets first, then any target the last build wrote, so the
    SPA dropdown and Potato Mode render and default to the same first entry.

    Memoized per (config stat, coverage snapshot) — both inputs to the merge,
    the same contract every other coverage-derived memo follows.  Keying on the
    config alone would have been the obvious half: the parsed config
    self-invalidates on its stat, so without the config half in this key the
    two disagreed.  Adding a target to ``rebrew-project.toml`` while the
    server ran left ``_get_targets_config`` reporting it (and every target
    check accepting it) while the dropdown, ``/api/targets`` and Potato Mode's
    list omitted it until the next rebuild cleared the memo.  Both halves are
    named here so neither depends on an event that may never fire.

    The coverage half is stat'ed before ``coverage_snapshots`` reads, and
    re-checked before the entry is published, so a rebuild that commits during
    the read is answered by the next request rather than by a list filed under
    the fingerprint that superseded it.  That reader runs only on a miss: a hit
    is answered from the memo, because reaching it costs a directory walk and
    the merged list is exactly what the key already proved unchanged.

    Raises :class:`CoverageTomlError` when the directory holds no readable
    document: that is not "a project with no built targets", it is a project
    with nothing to serve, and every caller answers it with the 503 contract.
    """
    global _RESOLVED_TARGETS_CACHE
    # The snapshot token is taken BEFORE the read it describes, and re-checked
    # at publish, like every other coverage-derived memo.  Taken after
    # ``coverage_snapshots()`` it names the build that landed during the read
    # while the list is built from the previous one, and a rebuild whose
    # ``clear_target_cache`` has already run never comes back to clear it: the
    # next build's target is missing from /api/targets, the dropdown and Potato
    # until the build after that.
    portable = config.snapshot_override() is not None
    # A caller that already took its token for this request (every
    # target-scoped handler stats before its snapshot read, for its ETag and
    # memo key) passes it in: re-deriving it here paid a second full
    # ``versions()`` walk — a glob plus a stat per document, and in live mode
    # a ``load_project_coverage`` poll — for the same build the caller had
    # just named.  ``None`` means unreadable, not "not supplied", so the
    # supplied token needs its own marker: only a caller that took one can
    # pass a non-None ``snap`` here, and treating ``None`` as unsupplied
    # re-derives an unreadable directory's token (which is ``None`` again)
    # at the cost of one walk on the 503 path.  The publish re-check below
    # stays a fresh read either way.
    key: _ResolvedTargetsKey = (
        None if portable else config_fingerprint(_project_dir()),
        _snapshot_db_mtime() if snap is None else snap,
    )
    _config_stat_unknown = not portable and key[0] is None
    with _RESOLVED_TARGETS_CACHE_LOCK:
        cached = _RESOLVED_TARGETS_CACHE
        if not _config_stat_unknown and cached is not None and cached[0] == key:
            # Copy out: the cached list is shared with every concurrent
            # caller, and one caller appending to / mutating it would
            # corrupt the memo for all of them.
            return [dict(entry) for entry in cached[1]]

    # Past the cache check, because a hit needs neither the reader nor the
    # merge, and ``coverage_snapshots`` is a fresh ``glob`` plus a ``stat`` per
    # document on every call.  Held outside the lock: rebrew's reader memoizes
    # the parse itself, so the walk is the whole cost, and serializing it behind
    # the package lock made every concurrent target-scoped request queue on it
    # for a value the previous one had already produced.  The read still happens
    # after the token it is published under is stat'ed, and the re-check below
    # still covers a rebuild committing across it.
    snapshots = coverage_snapshots()
    with _RESOLVED_TARGETS_CACHE_LOCK:
        # A racing thread may have filled this key while the reader ran; keep
        # whichever landed first, so every caller sees one list.
        cached = _RESOLVED_TARGETS_CACHE
        if not _config_stat_unknown and cached is not None and cached[0] == key:
            return [dict(entry) for entry in cached[1]]

        # Config-declared targets come first and are always addressable, even
        # before their first build — "declared in the project config" is what
        # makes a never-built target valid, so it must not 404.  The merge is
        # `_merge_targets`, shared with the `/api/targets` handler that
        # already holds its snapshots read.
        targets_list = _merge_targets(snapshots)

        # A memo derived from the degraded (config-unreadable) list is not
        # filed under a fingerprint that never produced a complete one: the
        # read succeeded exactly when the memo holds that fingerprint.
        config_read_ok = portable or (
            not _config_stat_unknown
            and _TOML_CONFIG_CACHE is not None
            and key[0] == _TOML_CACHE_MTIME
        )
        if _snapshot_db_mtime() == key[1] and config_read_ok:
            _RESOLVED_TARGETS_CACHE = (key, targets_list)
        # Copy out for the same reason as the cache-hit arms above: this
        # thread's list may be the very object just filed in the memo.
        return [dict(entry) for entry in targets_list]


def find_dll_path(target: str) -> Path | None:
    """Find the target binary from its portable snapshot or project config.

    Returns ``None`` when *target* has no ``[targets.<tid>].binary`` entry —
    the caller then reports a target-specific error instead of silently
    serving a different target's DLL (previously fell back to SERVER's
    binary, which produced plausible-but-wrong disassembly for config-less
    targets) — and when the configured path names something outside the
    project tree, which is a refusal of the file rather than of the target.

    The lookup folds both sides through :func:`target_key`, so a target whose id
    the document spells differently from the config still finds its binary.  On
    a case-insensitive filesystem this is the same identity ``coverage_for``
    resolves, and a miss here meant ``/asm`` refused a target whose coverage the
    dashboard was rendering from the same id.
    """
    if config.snapshot_override() is not None:
        binary = coverage_for(target).paths.get("originalDll")
        if binary:
            # Portable offsets describe this binary even beside another project config.
            if not isinstance(binary, str) or "\x00" in binary or binary.startswith("//"):
                _log.warning(
                    "Refusing portable original DLL for target %s: not a plain relative path",
                    _log_safe(target),
                    extra=request_log_fields(404, target=_log_safe(target)),
                )
                return None
            # A Windows-written portable ref spells "\\", a filename
            # character on POSIX, so fold it to "/" before Path parses it.
            relative = Path(binary.replace("\\", "/").removeprefix("/"))
            if not is_plain_relative(relative):
                _log.warning(
                    "Refusing portable original DLL %s for target %s: outside the project tree",
                    _log_safe(binary),
                    _log_safe(target),
                    extra=request_log_fields(404, target=_log_safe(target)),
                )
                return None
            root = _project_dir().resolve()
            try:
                portable_binary = (root / relative).resolve()
            except (OSError, ValueError) as exc:
                _log.warning(
                    "Refusing portable original DLL %s for target %s: %s",
                    _log_safe(binary),
                    _log_safe(target),
                    _log_safe(str(exc)),
                    extra=request_log_fields(404, target=_log_safe(target)),
                )
                return None
            if not portable_binary.is_relative_to(root):
                _log.warning(
                    "Refusing portable original DLL %s for target %s: outside the project tree",
                    _log_safe(binary),
                    _log_safe(target),
                    extra=request_log_fields(404, target=_log_safe(target)),
                )
                return None
            return portable_binary
    targets = _get_targets_config()
    t_info = targets.get(target)
    if t_info is None:
        wanted = target_key(target)
        t_info = next(
            (info for tid, info in targets.items() if target_key(tid) == wanted),
            None,
        )
        if t_info is None:
            return None
    filename = t_info.get("filename", "") if isinstance(t_info, dict) else ""
    if not filename or "\x00" in filename:
        return None
    root = _project_dir()
    candidate = root / filename
    # rebrew-project.toml is untrusted input like a coverage document: it
    # arrives in the checkout, and `[targets.X].binary` is read here and its
    # bytes served from /asm and /bytes. The loader already joined the value
    # onto the root, so containment is the rule left: an absolute value, a
    # parent hop, or a symlink out of the tree would otherwise name any file
    # the process can read. The resolve settles all three at once, and a
    # non-strict resolve normalizes a path that does not exist, which is the
    # common case for a stale config.
    try:
        resolved = candidate.resolve()
    except OSError, ValueError:
        # A name the platform cannot resolve at all (a NUL byte) is a
        # refusal, not a path.
        resolved = None
    if resolved is None or not resolved.is_relative_to(root.resolve()):
        _log.warning(
            "Refusing [targets.%s].binary outside the project tree: %s",
            _log_safe(target),
            _log_safe(filename),
            extra=request_log_fields(404, target=_log_safe(target)),
        )
        return None
    return candidate


def _is_known_target(target: str) -> bool:
    """Whether *target* is a declared or built target (resolve_targets).

    resolve_targets is the membership rule every route uses; caching against
    any other key lets an attacker grow DLL_DATA one entry per distinct path
    segment until config_fp moves.  Callers decide this BEFORE taking
    DLL_LOCK (see _cache_dll_unavailable), never under it.

    An empty or unreadable coverage set (no project yet) reads as "no targets
    known", and load_dll is still called straight from tests with a
    monkeypatched find_dll_path and an arbitrary key.  To keep those callers
    working while still bounding the memo, the caller also consults the
    _get_targets_config set directly; a target configured there (or whose
    config read is empty because there is no project) is allowed through.
    """
    # Folded through target_key, like coverage_for, find_dll_path, the API's
    # _require_target and the CLI's --target check: the id a route carries is
    # the spelling the client sent (path_param does not normalize), and an
    # NFD spelling of an NFC config id -- the form a macOS filesystem returns
    # for its own filenames -- missed here while every sibling lookup found
    # the target, so load_dll served the binary uncached (and warned on the
    # unavailable arm) for a target /stats rendered.
    wanted = target_key(target)
    try:
        for entry in resolve_targets():
            if target_key(str(entry.get("id", ""))) == wanted:
                return True
    except Exception as exc:  # no project / empty coverage set
        _log.warning(
            "resolve_targets unavailable for target %s: %s: %s",
            _log_safe(target),
            type(exc).__name__,
            _log_safe(str(exc)),
            extra=metrics.log_fields(
                event="known_target_unavailable", source="resolve_targets", target=_log_safe(target)
            ),
        )
    try:
        config_targets = _get_targets_config()
    except Exception as exc:  # harnes tests with no project: no config
        _log.warning(
            "targets config unavailable for target %s: %s: %s",
            _log_safe(target),
            type(exc).__name__,
            _log_safe(str(exc)),
            extra=metrics.log_fields(
                event="known_target_unavailable", source="targets_config", target=_log_safe(target)
            ),
        )
        config_targets = {}
    return target_key(target) in {target_key(tid) for tid in config_targets} or not config_targets
    # An empty config means no project at all: allow the load so a valid
    # find_dll_path still populates the memo; the _DLL_DATA_MAX bound caps it.


def _evict_oldest_dll(target: str) -> None:
    # Drop oldest DLL memo entries past _DLL_DATA_MAX so a large legitimate
    # target set cannot grow it without limit.  Caller holds DLL_LOCK; the
    # target-not-present guard keeps the entry being filed from evicting
    # itself.  The paired stamp entry drops with its bytes.
    while len(DLL_DATA) >= _DLL_DATA_MAX and target not in DLL_DATA:
        oldest = next(iter(DLL_DATA))
        del DLL_DATA[oldest]
        _DLL_STAMPS.pop(oldest, None)


def _cache_dll_unavailable(
    target: str,
    config_fp: _DllSourceKey,
    stamp: tuple[int, int, int, int, int] | None,
    dll_path: Path | None,
    warning: str,
    *args: object,
) -> bytes | None:
    """Record *target*'s DLL as unloadable, logging *warning* once.

    The failure paths that are permanent for as long as the config is
    unchanged (no configured binary, an oversize read) end here so the
    double-checked insert lives in one place instead of once per path: another
    thread may have loaded the binary while this thread was doing the work
    that failed, and that successful load wins.  A read that raises OSError is
    the exception: it is not cached, so a transient failure costs a retry
    rather than pinning the target to no DLL for the config's lifetime.
    Nothing is recorded once *config_fp* has moved on: the verdict describes
    the config this load resolved against, and recording it would pin it past
    the edit that fixes it.  String arguments are control-char escaped
    on the way to the log; numbers are passed through for %d.
    """
    # Membership is decided BEFORE DLL_LOCK: _is_known_target walks
    # resolve_targets (filesystem glob/stat) and the config memo, and
    # holding DLL_LOCK across it both stalls every load_dll caller behind
    # that I/O and nests DLL_LOCK -> _RESOLVED_TARGETS_CACHE_LOCK, the
    # reverse of resolve_targets' own nesting.
    known = _is_known_target(target)
    with DLL_LOCK:
        if config_fp == (None, None) or config_fp != _DLL_CONFIG_MTIME:
            return None
        if target in DLL_DATA and _stamp_current(target, stamp):
            return DLL_DATA[target]
        if target in DLL_DATA and not _dll_install_wins(target, stamp, _binary_stamp_at(dll_path)):
            # A fresher loader filed this target while this verdict was
            # being reached (its stamp differs from the recorded one);
            # a refusal describing the previous file version must not
            # overwrite those bytes with a cached None.
            return DLL_DATA[target]
        if not known:
            return None
        _evict_oldest_dll(target)
        DLL_DATA[target] = None
        if stamp is None:
            _DLL_STAMPS.pop(target, None)
        else:
            _DLL_STAMPS[target] = stamp
    # The warning is emitted after the lock is released, not under it: the
    # verdict above is decided and recorded in one critical section, and
    # only the thread that records a fresh verdict reaches this line (the
    # once-only semantics), while a log handler's I/O no longer stalls
    # every concurrent load_dll caller queued on DLL_LOCK.
    _log.warning(
        warning,
        *(_log_safe(a) if isinstance(a, str) else a for a in args),
        extra=metrics.log_fields(event="dll_unavailable", target=target),
    )
    return None


def load_dll(
    target: str, stamp_hint: tuple[int, int, int, int, int] | None = None, /
) -> bytes | None:
    """Load DLL bytes for a target into DLL_DATA (thread-safe).

    *stamp_hint* is a stamp the caller has just taken for its own validator
    (``/asm`` and ``/bytes`` both stamp before loading).  The cache-hit check
    below consumes it directly instead of resolving the binary path a second
    time to re-stat it; a hint of ``None`` keeps today's resolve-and-stat.
    The hint decides nothing else: on a miss the loader still resolves the
    path and stamps it afresh, and the install still re-reads the stamp under
    the lock, so a rebuild straddling the hint cannot file stale bytes.

    Why no outer check: reading DLL_DATA[target] outside the lock races with
    dict resize triggered by __setitem__ in another thread.  The GIL protects
    individual bytecodes but not multi-step dict operations during resize.

    DLL_DATA is keyed by target alone, so a config edit that re-points
    ``[targets.X].binary`` — or gives a target one it had none of — left the
    old bytes (or the ``None`` of a not-yet-configured target) served to /asm
    and /bytes until the next coverage rebuild.  Re-pointing a binary is an
    operator edit to rebrew-project.toml: it reaches no server code, and the
    rebuild broadcast that clears this dict fires on the DB alone.  The memo
    therefore carries the same config stat its path resolution keys on
    (:func:`config_fingerprint`) and drops every entry when that moves,
    the contract :func:`_get_targets_config` already follows. Portable mode
    also keys on the documents, which supply the binary path in that mode.
    """
    global _DLL_CONFIG_MTIME
    _portable = config.snapshot_override() is not None
    config_fp = (
        config_fingerprint(_project_dir()),
        _snapshot_db_mtime() if _portable else None,
    )
    # Live mode only: a failed config stat proves nothing, so no DLL_DATA
    # entry may hit or file under it. Portable mode keys on the documents
    # instead, whose None half already means "unreadable" upstream.
    _config_stat_unknown = not _portable and config_fp[0] is None
    if stamp_hint is not None:
        # Warm hit on the caller's own fresh stamp: the filed entry is
        # current under the same fingerprint and stamp checks the locked
        # path below applies, so resolving the binary path again (two
        # ``Path.resolve()`` walks in live mode, a snapshot load in
        # portable mode) would only re-derive a path the hit never reads.
        # A miss falls through to the resolve below unchanged: the hint
        # decides the hit, never the install.
        with DLL_LOCK:
            if (
                not _config_stat_unknown
                and _DLL_CONFIG_MTIME is not None
                and config_fp == _DLL_CONFIG_MTIME
                and target in DLL_DATA
                and _stamp_current(target, stamp_hint)
            ):
                return DLL_DATA[target]
    dll_path = find_dll_path(target)
    #: The stamp the hit check below judges, and the one a miss installs
    #: under.  ``_binary_stamp_at`` stats twice (here and under the lock at
    #: install), which is the loader's own straddle defence and stays: the
    #: hint replaces only this pre-lock stat, never the install re-read.
    stamp = stamp_hint if stamp_hint is not None else _binary_stamp_at(dll_path)
    with DLL_LOCK:
        if _config_stat_unknown:
            pass
        elif _DLL_CONFIG_MTIME is None:
            _DLL_CONFIG_MTIME = config_fp
        elif config_fp != _DLL_CONFIG_MTIME:
            # A fingerprint adopted since this load resolved means a newer
            # config/snapshot generation already cleared the memo.  Do not
            # re-adopt this load's older fingerprint: a herd straddling a
            # rebuild would ping-pong the memo between generations, each
            # stale thread clearing the fresh entries the winner just
            # installed and then caching its own pre-edit bytes as current.
            # Fall through as a miss; the install below re-checks the
            # fingerprint and hands these bytes back uncached, the same
            # refusal _cache_dll_unavailable already makes.
            pass
        elif target in DLL_DATA and _stamp_current(target, stamp):
            return DLL_DATA[target]
    if dll_path is None:
        return _cache_dll_unavailable(
            target,
            config_fp,
            stamp,
            dll_path,
            "No [targets.%s].binary configured; cannot load DLL for target %s",
            target,
            target,
        )
    try:
        # The stamp above already statted this path (``_binary_stamp_at``);
        # reuse its size when it read one — the same (mtime, size, ino,
        # ctime) tuple that keys the memo answers the cap question too, so a
        # cache-hit-miss load pays one stat, not two.  A None stamp (no stat
        # succeeded) still stats here and still gets the OSError arm below.
        # The bounded read that follows is the actual guard against a file
        # that grown between the stamp and the open, so reusing the stamp's
        # size cannot admit more than the cap allows.
        file_size = stamp[1] if stamp is not None else dll_path.stat().st_size
        if file_size > _MAX_DLL_SIZE:
            return _cache_dll_unavailable(
                target,
                config_fp,
                stamp,
                dll_path,
                "DLL %s (%d MiB) exceeds %d MiB limit, skipping",
                str(dll_path),
                -(-file_size // _DLL_READ_CHUNK),
                -(-_MAX_DLL_SIZE // _DLL_READ_CHUNK),
            )
        # The stat above bounds nothing the read can return — the file may
        # be replaced or grown between the two — so the read itself is
        # bounded, through the descriptor the size check measured.  A
        # swapped path is read at the new path's current size only insofar
        # as the read's own cap clamps it; without the cap read_bytes()
        # would materialise the whole grown file in memory.
        with dll_path.open("rb") as fh:
            chunks: list[bytes] = []
            remaining = _MAX_DLL_SIZE + 1
            while remaining > 0:
                chunk = fh.read(min(_DLL_READ_CHUNK, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
        data = b"".join(chunks)
        if len(data) > _MAX_DLL_SIZE:
            return _cache_dll_unavailable(
                target,
                config_fp,
                stamp,
                dll_path,
                "DLL %s (%d MiB) exceeds %d MiB limit after read, skipping",
                str(dll_path),
                -(-len(data) // _DLL_READ_CHUNK),
                -(-_MAX_DLL_SIZE // _DLL_READ_CHUNK),
            )
    except OSError as exc:
        _log.warning(
            "Failed to load DLL for target %s at %s: %s: %s",
            _log_safe(target),
            _log_safe(str(dll_path)),
            type(exc).__name__,
            # An OSError message quotes the path that failed, which here comes
            # from rebrew-project.toml; escaped so a project file carrying a
            # control byte cannot split the line.
            _log_safe(str(exc)),
            extra=request_log_fields(500, target=_log_safe(target)),
        )
        return None
    # As in _cache_dll_unavailable: membership before the lock (no I/O or
    # second lock under DLL_LOCK).
    known = _is_known_target(target)
    with DLL_LOCK:
        # A config edit landing during the read resolves this load against a
        # path that is no longer current; caching its bytes would serve the
        # binary the edit just replaced.  Hand them back uncached instead.
        if _config_stat_unknown or config_fp != _DLL_CONFIG_MTIME:
            return data
        if not known:
            return data
        if not _dll_install_wins(target, stamp, _binary_stamp_at(dll_path)):
            # A concurrent loader already filed this target from a
            # different file version while this read was in flight;
            # overwriting it would regress the memo to the bytes this
            # load resolved against (stamp-less, immortal stale bytes
            # after a stat blip).  Hand these back uncached instead,
            # the same refusal as the config-edit arm above.
            return data
        _evict_oldest_dll(target)
        DLL_DATA[target] = data
        if stamp is None:
            _DLL_STAMPS.pop(target, None)
        else:
            _DLL_STAMPS[target] = stamp
        return data


# ── Compression ────────────────────────────────────────────────────


def _header(name: str, default: str = "") -> str:
    """A request header as text, or *default* when the value is not text.

    A WSGI server decodes raw header bytes as latin-1, so a peer can send a
    byte above 0x7f.  Bottle re-reads environ values as UTF-8 and raises
    UnicodeDecodeError on one, which would turn a junk header into a 500 and a
    traceback in the log on every request.  A header that is not decodable text
    carries no usable value, so it reads as absent — the same answer the
    RFC 9110 grammar gives for a value that is not a valid field value.

    The guard is UnicodeError, not UnicodeDecodeError, because bottle's
    re-decode fails in both directions: it encodes the environ value back to
    latin-1 before decoding it as UTF-8, so a value that already holds a
    character above U+00FF raises UnicodeEncodeError from that encode.  The
    latin-1 reading the WSGI server hands over cannot produce one, but a
    harness (or any server that decodes headers as UTF-8) can, and the answer
    has to be the same "absent" either way: this runs in the before_request
    hook, so the failure would be a 500 on every path, before the auth hook.
    """
    try:
        return cast(str, request.headers.get(name, default))
    except UnicodeError:
        return default


def header_present(name: str) -> bool:
    """Whether the request carries *name* at all, whatever its value.

    :func:`_header` cannot answer that: a header sent with an empty value and
    one not sent are the same ``""`` to it.  A gate that admits the second must
    not admit the first, so the two are read apart here.
    """
    return name in request.headers


#: How long a browser is told to reach this dashboard over HTTPS only.
#: One year, the value the preload list expects, and deliberately WITHOUT
#: ``includeSubDomains``: a deployment that serves this dashboard from a
#: subdomain of a host running other services would otherwise pin THOSE to
#: HTTPS for a year over a decision taken here, where the operator cannot see
#: it.  The dashboard's own name is what this response protects.
HSTS_MAX_AGE_SECONDS = 31_536_000


def request_is_https() -> bool:
    """Whether this request reached the process over TLS.

    ``wsgi.url_scheme`` is what the server itself saw, which is the whole
    truth for the bundled ``wsgiref`` listener (always ``http``, it speaks no
    TLS) and for a mount behind a TLS-terminating server that sets it.

    ``X-Forwarded-Proto`` is NOT read: it is client-supplied and any peer
    can send it.  Believing it over plaintext makes both answers STRICTER
    in a way that self-DoSes the legitimate user (a ``Secure`` cookie a
    plaintext browser will not store, an HSTS pin a plaintext browser
    discards), and a TLS-terminating reverse proxy must be configured to set
    ``wsgi.url_scheme`` itself (or sit behind a proxy-aware WSGI middleware
    that strips client-supplied forwarded headers) rather than having the
    app trust the header unconditionally.
    """
    scheme = cast(str, request.environ.get("wsgi.url_scheme", "http"))
    return scheme.lower() == "https"


#: An RFC 9110 qvalue in ASCII: ``0`` .. ``1`` with an optional decimal
#: fraction of at most three digits, and a fraction under ``1`` that is
#: all zeros.  ``1.5`` matched ``[01](?:\.[0-9]+)?`` and read as fully
#: acceptable, so a value past the grammar's ceiling admitted an encoding
#: the client never validly offered.  ``float()`` accepts every code
#: point ``str.isdigit()`` calls a digit, so a q-value in another
#: script's digits spelled a valid exclusion or acceptance in a spelling
#: no client documents: the ASCII run is the number the grammar gives,
#: which is the same rule every request-supplied integer in this package
#: holds (``config._ASCII_INT``).
_QVALUE: Final = re.compile(r"(?:0(?:\.[0-9]{1,3})?|1(?:\.0{1,3})?)")


#: Every encoding this server can produce, most preferred first.  ONE list:
#: :func:`_best_encoding` walks it in order, and the precompressed static path
#: (:func:`static_variant_key`, :func:`compress_static_variants`) reads the same
#: order for its cache key, so a client cannot be offered a representation the
#: dynamic path would refuse or vice versa.
SUPPORTED_ENCODINGS: tuple[str, ...] = ("zstd", "br", "gzip")
#: Membership form of :data:`SUPPORTED_ENCODINGS` for the per-token test in
#: :func:`accepted_encodings`: a token naming none of these can never reach
#: the returned set, so its parameters are not parsed at all.
_SUPPORTED_ENCODING_SET: Final = frozenset(SUPPORTED_ENCODINGS)


def accepted_encodings(accept_encoding: str) -> frozenset[str]:
    """Which of :data:`SUPPORTED_ENCODINGS` the client will accept.

    Parses comma-separated tokens to avoid false substring matches (e.g.
    'not-zstd' must not match 'zstd'), and honours q-values as an exclusion
    gate only — ``gzip;q=0`` means "not acceptable" (RFC 9110).  A bare ``*``
    matches nothing here: it names no specific encoding, and answering it with
    a guess is the dynamic path's job to make explicitly.

    Relative q-values are NOT ranked.  Every modern browser sends
    ``gzip, deflate, br, zstd`` with flat q-values, so ordering by q would pick
    by header order, not by merit.  Where a name is spelled twice the LOWER q
    wins, so a ``gzip;q=0`` anywhere in the list still refuses gzip: a ``max``
    here let any other spelling of the same token re-admit an encoding the
    client excluded.
    """
    candidates: dict[str, float] = {}
    for t in accept_encoding.split(","):
        # The name is tested before any parameter is split or lowered: a
        # token naming no supported encoding (``deflate``, ``identity``, an
        # attacker's invented token) is filtered out at the return below
        # whatever its q-value, so parsing its parameters cannot reach the
        # output. Supported tokens take the same strip/lower/parse path as
        # before, element for element.
        # ASCII trim only, never ``str.strip()``: HTTP optional whitespace
        # is SP/HTAB, so an NBSP-padded token is not the encoding it names
        # and must not select it -- the same rule every query parameter
        # takes.
        head, sep, rest = t.partition(";")
        name = strip_ascii_whitespace(head).lower()
        if not name or name == "*" or name not in _SUPPORTED_ENCODING_SET:
            continue
        q = 1.0
        params = [strip_ascii_whitespace(p).lower() for p in rest.split(";")] if sep else []
        for param in params:
            if param.startswith("q="):
                # The value is an ASCII qvalue, spelled out and parsed, not
                # float()'s: float() also parses "nan"/"inf" (neither of
                # which is a qvalue: nan slips past every comparison
                # (min(1.0, nan) is 1.0, so the token reads as fully
                # acceptable) and inf outranks every real exclusion beside
                # it) and every digit str.isdigit() calls a digit, so
                # gzip;q=<Arabic-Indic 1> selected gzip.  A q that is not
                # a finite ASCII number in 0..1 is not acceptable at all.
                spelling = param[2:]
                # ``min``, not assignment: a token carrying ``q`` twice
                # (``gzip;q=0;q=1``) must not let the later spelling revive
                # an exclusion the earlier one made, which is the same
                # lower-q-wins rule the candidate merge below applies
                # across duplicate tokens.
                parsed_q = float(spelling) if _QVALUE.fullmatch(spelling) else 0.0
                q = min(q, parsed_q)
        candidates[name] = min(candidates.get(name, 1.0), q)
    return frozenset(name for name in SUPPORTED_ENCODINGS if candidates.get(name, 0.0) > 0)


def _best_encoding(accept_encoding: str) -> str:
    """Return the best available compression encoding name, or empty string.

    Applies a fixed preference order (:data:`SUPPORTED_ENCODINGS`) to the
    encodings the client accepts.  This is the DYNAMIC policy, for payloads
    built per request: a fixed order keeps one compressor hot instead of
    compressing the same request body two or three ways.

    The precompressed path cannot use it — see :func:`static_variant_key`.
    """
    accepted = accepted_encodings(accept_encoding)
    for name in SUPPORTED_ENCODINGS:
        if name in accepted:
            return name
    return ""


# Brotli quality is the difference between a fast response and a stalled one.
# On a 5.6 MB coverage payload, measured: q=11 gives 334 KB in 5.9 s, q=5 gives
# 444 KB in 68 ms.  Dynamic responses pay that cost on every request (there is
# no compressed-response cache), and clients without zstd — Safari, older
# browsers — land on brotli, so q=11 there means a six-second stall on every
# load and every live reload.  110 KB is cheaper than 5.8 s on any real link.
BROTLI_DYNAMIC_QUALITY = 5
# The inlined index is compressed once and cached per encoding, and it has a
# hard byte budget (the initial congestion window), so it keeps maximum effort.
BROTLI_STATIC_QUALITY = 11

# zstd effort for the same precompressed surfaces.  The dynamic compressor
# above is level 3 because a multi-megabyte /data payload pays that cost on
# every request; the shell and the static assets are compressed once per
# encoding and then served from a dict, so they take the same "pay once, keep
# the effort" trade BROTLI_STATIC_QUALITY already makes.  Measured on the
# shipped assets: the bundle is ~134 KB and style.css ~30 KB (minified), and the extra
# effort is paid once per encoding rather than on every request.  Level 19 is
# where zstd stops returning a smaller frame on these bodies (level 22 matches
# it exactly), so this is the knee, not a guess.
ZSTD_STATIC_LEVEL = 19

# gzip's own maximum.  gzip is the fallback a scripted client lands on
# (python-requests advertises only gzip), and there it is the ONLY
# representation on the wire, so it is worth the highest level gzip offers.
# It still loses to both modern encodings on every payload measured here.
GZIP_STATIC_LEVEL = 9

# gzip's dynamic level: level 6, not gzip.compress's default 9.  Measured on a
# ~9 MB /data payload, -9 costs 2x the CPU of -6 for ~9% fewer bytes (96 ms ->
# 707 KB vs 45 ms -> 774 KB).  Dynamic responses pay this on every request, and
# scripted clients (python-requests advertises only gzip) always land here.
# Same reasoning as BROTLI_DYNAMIC_QUALITY.
GZIP_DYNAMIC_LEVEL = 6


def static_variant_key(accept_encoding: str) -> str:
    """Cache key naming the encodings a precompressed body may be chosen from.

    A precompressed response picks the SMALLEST representation the client can
    decode rather than a fixed preference, so its body is a function of the
    client's whole accepted set — not of any one token.  This key names that
    set, which is what makes the cache (and the ``Vary: Accept-Encoding``
    contract) sound: two clients with the same key get byte-identical
    responses, and a client can never be handed a body it did not ask for.

    The key is drawn from :data:`SUPPORTED_ENCODINGS` in that fixed order, so
    it is at most 2**3 spellings no matter what the client sends.  It is
    itself a valid ``Accept-Encoding`` value naming exactly that subset, which
    is what lets a cache pre-build a key without a client header to hand.
    """
    accepted = accepted_encodings(accept_encoding)
    return ", ".join(name for name in SUPPORTED_ENCODINGS if name in accepted)


def compress_static_variants(body: bytes, accept_encoding: str) -> tuple[bytes, str]:
    """Compress *body* to the smallest representation the client accepts.

    The precompressed counterpart of :func:`compress_payload`, for bytes built
    once and served many times (the SPA shell, the static assets).  Two
    differences from the dynamic path, both of which only make sense off the
    per-request path:

    * EVERY accepted encoding is produced and the smallest body wins, at
      maximum effort.  Compressing the same static bytes two or three ways
      costs nothing per request and guarantees the winner is the real minimum.
      The dynamic path cannot afford that, and must not: it keeps a fixed
      order and compresses once.
    * zstd runs at :data:`ZSTD_STATIC_LEVEL` rather than the dynamic level 3.

    Measured on the committed bundle, with the shipped levels
    (``tools/payload_budget.py`` re-derives these; do not hand-copy them
    here, where they go stale on the next bundle): the inlined shell is
    170,046 B raw, and brotli q11 gives 47,839 B against zstd's 51,317 B at
    level 19 and gzip's 55,501 B at level 9.  zstd wins on throughput, not
    on this payload, so choosing by size hands every client the brotli body
    and hands a zstd-first client 3,478 B more than necessary.  The
    smallest body no longer fits one initial congestion window (14,600 B);
    ``ui._TCP_CWND_BUDGET`` is the checked ceiling the bundle is held under,
    against every served encoding (``ui._check_payload_budget``), not only
    the smallest.

    Returns (body, "") when the client accepts none of the supported
    encodings, so the caller sets Content-Encoding only on a truthy name.

    One body, one accepted set.  A caller serving the same bytes under several
    sets compresses once with :func:`compress_static_bodies` and selects per set
    with :func:`select_static_variant`, rather than calling this per set.
    """
    accepted = accepted_encodings(accept_encoding)
    if not accepted:
        return body, ""
    # Inline the winner pick over the set just parsed: select_static_variant
    # would parse the same header a second time to arrive at the set this
    # call already holds. The candidates dict comprehension above already
    # compressed exactly the accepted names, so the second parse selected
    # among bodies that exist. Tie-break and order are SUPPORTED_ENCODINGS,
    # as in select_static_variant.
    candidates = {name: compress_static_body(body, name) for name in accepted}
    best_name, best_body = min(
        ((name, candidates[name]) for name in SUPPORTED_ENCODINGS if name in accepted),
        key=lambda pair: len(pair[1]),
    )
    return best_body, best_name


def compress_static_body(body: bytes, encoding: str) -> bytes:
    """Compress *body* once, at static effort, in *encoding*."""
    if encoding == "zstd":
        return _get_zstd_compressor(static=True).compress(body)
    if encoding == "br":
        return cast("bytes", brotli.compress(body, quality=BROTLI_STATIC_QUALITY))
    return gzip.compress(body, compresslevel=GZIP_STATIC_LEVEL)


def compress_static_bodies(body: bytes) -> dict[str, bytes]:
    """Compress *body* once per supported encoding, at static effort.

    One body is served under every accepted-encoding set the shell and the
    static assets are keyed on, and the answer for a set is always one of these
    three bodies: a set selects among them and never needs a fourth
    compression.  A caller that wants many sets at once therefore pays three
    compressions rather than one per set, and the expensive one runs once —
    brotli at :data:`BROTLI_STATIC_QUALITY` is milliseconds per call on the
    shell, and zstd reuses the thread-local static compressor rather than
    allocating a fresh :data:`ZSTD_STATIC_LEVEL` context on every call.
    """
    return {name: compress_static_body(body, name) for name in SUPPORTED_ENCODINGS}


def select_static_variant(
    candidates: dict[str, bytes], accept_encoding: str, identity: bytes
) -> tuple[bytes, str]:
    """Smallest of *candidates* the client accepts, and its encoding.

    *identity* is the uncompressed body, returned with an empty encoding when
    the client accepts none of the supported encodings, so the caller can set
    Content-Encoding only on a truthy name.  A tie goes to the earlier name in
    :data:`SUPPORTED_ENCODINGS`, so bytes that compress to the same length two
    ways are always served under the same encoding.
    """
    accepted = accepted_encodings(accept_encoding)
    best: tuple[bytes, str] | None = None
    for name in SUPPORTED_ENCODINGS:
        if name not in accepted:
            continue
        candidate = candidates[name]
        if best is None or len(candidate) < len(best[0]):
            best = (candidate, name)
    if best is None:
        return identity, ""
    return best


#: Below this size the framing costs more than the squeeze saves, so the
#: response is sent as it is.  Measured: zstd spends 9 bytes on a frame and 13
#: more building its dictionary, so a 47-byte empty target list came back as 56
#: on the wire, and every 4xx envelope (the refusal bodies are one short line of
#: JSON) paid the same tax.  The saving above the floor is real and the CPU is
#: what compress_payload exists to spend; below it neither is true.  The
#: repo-file route makes the same trade at its own size
#: (:data:`recoverage.ui._REPO_MIN_COMPRESS_BYTES`).
MIN_COMPRESS_BYTES = 256


def compress_payload(body: bytes, accept_encoding: str) -> tuple[bytes, str]:
    """Compress body with the best algorithm the client accepts.

    Returns (compressed_body, encoding_name). encoding_name is "" if no
    compression was applied, guaranteeing the caller can always set
    Content-Encoding only when encoding is truthy — which includes a body under
    :data:`MIN_COMPRESS_BYTES`, served whole rather than grown by a frame.
    """
    if len(body) < MIN_COMPRESS_BYTES:
        return body, ""
    encoding = _best_encoding(accept_encoding)
    if encoding == "zstd":
        return _get_zstd_compressor().compress(body), "zstd"
    if encoding == "br":
        return brotli.compress(body, quality=BROTLI_DYNAMIC_QUALITY), "br"
    if encoding == "gzip":
        return gzip.compress(body, compresslevel=GZIP_DYNAMIC_LEVEL), "gzip"
    return body, ""


# ── Search folding ─────────────────────────────────────────────────


def fold_text(text: str | None) -> str | None:
    """NFC + full case folding: the one form a name is searched in.

    ONE folding for every server-side search and name lookup.  It used to be a
    SQL function (``rc_fold``) ORed beside an ASCII-only ``LIKE``, because the
    comparison happened inside SQLite and a ``LIKE`` folds case for ASCII alone;
    the coverage documents are read into Python now, so both sides fold here and
    the split has no reason to exist.  The guarantee it protected is unchanged
    and stronger: a term that matches what the SPA highlights matches a row
    here, ß folds to ss, and the NFD spelling of a name (what a macOS-side tool
    writes) matches its NFC twin.

    ``casefold``, not ``lower``: it is the folding operator for caseless
    matching.  Compatibility folding is deliberately not applied — NFKC would
    make a superscript or a circled digit compare equal to a plain letter, which
    is not what a substring search should claim.  NULL passes through for
    callers holding an absent optional column; a text column read from a
    document is never NULL.
    """
    if text is None:
        return None
    # ASCII is a fixed point of both halves: NFC composes nothing (no ASCII
    # sequence composes or decomposes) and `casefold` on ASCII is `lower`.
    # Spelling the fast path out keeps the output, not a regrouping of it.
    if text.isascii():
        return text.lower()
    return unicodedata.normalize("NFC", text).casefold()


def fold_match(haystack: str | None, needle: str) -> bool:
    """Whether *needle* occurs in *haystack* under the one folding.

    The in-memory replacement for ``COALESCE(col, '') LIKE ? ESCAPE '\\'``
    ORed with ``rc_fold(col) LIKE ?``.  A NULL column folds as the empty
    string, which no non-empty term matches — the answer ``COALESCE`` gave a
    nullable ``symbol``.
    """
    return fold_match_folded(haystack, fold_needle(needle))


def fold_needle(needle: str) -> str:
    """:func:`fold_text` of *needle*, for the loop arms of :func:`fold_match`.

    A search term is loop-invariant across every column of every row, and
    NFC composition plus ``casefold`` is not free: folding it once per call
    made a filtered list pay four normalizations of the same string per
    function.  Callers that test a whole collection fold once and pass the
    result to :func:`fold_match_folded`.
    """
    return cast(str, fold_text(needle))


def fold_match_folded(haystack: str | None, folded_needle: str) -> bool:
    """:func:`fold_match` against a needle :func:`fold_needle` already folded.

    Same comparison, same NULL answer: a caller holding a folded term must
    not reach for :func:`fold_text` itself, because a second fold of an
    already-folded string is not guaranteed to be a fixed point for every
    input.
    """
    return folded_needle in (fold_text(haystack) or "")


#: The characters a hexadecimal address can hold, plus the ``0x`` prefix's
#: ``x``, which is what the spelling itself contributes.  Folding is
#: case-independent, so the folded form of a hex address is drawn from this set
#: and nothing else.
_HEX_SPELLING_CHARS = frozenset("0123456789abcdefx")


def fold_can_match_hex(folded_needle: str) -> bool:
    """Whether *folded_needle* could occur in a ``0x``-prefixed hex address.

    A search that matches one of a row's hex address columns has to build that
    column to test it, and there are two spellings per row (``_format_va``
    prints both) plus a fold of each.  A term holding a character no hex
    address can contain cannot match either spelling, so the whole arm is
    skipped: the common case, a name the reader typed, stops formatting and
    folding two strings per row per keystroke.

    The test is on the FOLDED needle, which is what the comparison uses, and
    it is necessary rather than sufficient: a term inside this alphabet can
    still match nothing, and then the columns are built and miss as before.  A
    term outside it cannot match one, so skipping is the same answer the
    comparison would have given.
    """
    return _HEX_SPELLING_CHARS.issuperset(folded_needle)


def fold_can_match_decimal(folded_needle: str) -> bool:
    """:func:`fold_can_match_hex` for a bare decimal number.

    ``str(va)`` is a ``-`` at most plus ASCII digits — a document VA may be
    negative, and every reader renders one — so the folded needle must be
    that shape.  ``str.isdigit`` also accepts every Unicode ``Nd`` digit, which
    the column it guards can never hold: an Arabic-Indic needle passes the
    guard, pays for the folded column and then matches nothing.  ``isascii``
    is what rejects those, and over ASCII ``isdigit`` is exactly ``0``-``9``:
    an empty string is not a digit string on either spelling.
    """
    body = folded_needle[1:] if folded_needle[:1] == "-" else folded_needle
    return folded_needle.isascii() and body.isdigit()


# ── Function list ordering ─────────────────────────────────────────
#
# ONE key table for both function lists (the API page and the Potato table),
# because a page boundary is a page boundary: the two surfaces must not be able
# to order the same rows differently and hand a reader a different row 1.

#: Every column a function list can be ordered by, and the ONE spelling of
#: that vocabulary in the package.  Each surface narrows it (the API list takes
#: the whole set, the Potato table the columns it renders) rather than writing
#: its own: three lists of the same six names is three places a renamed or
#: dropped column leaves a spelling behind, and a stale spelling does not fail
#: loudly, it silently answers the default order for a column the reader asked
#: for.  Membership is the whole contract; the order here is documentation.
FUNCTION_SORT_COLUMNS: tuple[str, ...] = (
    "va",
    "name",
    "size",
    "status",
    "symbol",
    "module",
)

#: The columns :func:`function_sort_key` reads through ``getattr``, mapped to
#: the attribute each one names.  ``size`` is absent because it is handled by
#: an arm of its own: its NULL needs a tuple the rest do not, and a key whose
#: attribute is not in this table would raise rather than sort.  An unknown
#: field is the caller's to reject, not this table's.  Every key is a
#: :data:`FUNCTION_SORT_COLUMNS` member, and every one but ``size`` is a plain
#: attribute, which is what keeps the two tables from disagreeing about what
#: the package can sort by.
FUNCTION_SORT_FIELDS: dict[str, str] = {
    "va": "va",
    "name": "name",
    "status": "status",
    "symbol": "symbol",
    "module": "module",
}


def function_sort_key(field: str) -> Callable[[Function], Any]:
    """The key *field* orders a function list by, resolved once per list.

    The column a list is sorted by is part of the ORDER, not of the row, so it
    is resolved here rather than inside the per-row key: a list endpoint builds
    a key for every row of the match set to answer a page of 50, and a dict
    lookup plus a branch per row is half the cost of the sort itself (measured
    4.5 ms of a 10.7 ms request against a 6000-function match set).

    The key is the bare attribute for every column but ``size``, where an
    unknown size sorts before every known one (``(0, 0)`` vs ``(1, n)``, so the
    unsized row never meets an int comparison); every other column is a
    non-optional attribute and needs no such arm.
    """
    if field == "size":
        return lambda fn: (0, 0) if fn.size is None else (1, fn.size)
    return attrgetter(FUNCTION_SORT_FIELDS.get(field, "va"))


# ── Snapshot projections ───────────────────────────────────────────
#
# Every served object is built here from the snapshot, in the order and with
# the key names the SQLite projections used.  The JSON builders are dicts, not
# SQL: the documents are already parsed, so a `json_object(...)` shape would be
# a string built to be parsed back.

#: A lone surrogate (U+D800..U+DFFF), the one thing `_plain` rewrites in a
#: string.  Compiled once at module scope so the per-cell scan in
#: `cell_json`/`cells_json` does not recompile it per cell.
_SURROGATE_RE: Final = re.compile(r"[\ud800-\udfff]")

#: Bit length below which an int is guaranteed to spell within CPython's
#: ``sys.get_int_max_str_digits()`` limit (4300 by default): ``3 * limit``
#: bits hold fewer than ``limit`` decimal digits because ``log2(10) > 3``, so
#: the common case never pays for the exact test in :func:`_plain`.  An int
#: at or past it is spelled by ``str`` there — the very conversion ``json``
#: would attempt — and only the digit-limit refusal blanks it.
_JSON_INT_SAFE_BITS: Final = 3 * sys.get_int_max_str_digits()


def _json_spellable_int(value: int) -> bool:
    """Whether ``json.dumps`` can spell *value* without raising ``ValueError``.

    A document int is bounded by the TOML reader's own digit limit, but the
    sums this package derives from it are not: ten cells of ``10**4299`` bytes
    each sum to ``10**4300``, a 4301-digit int ``json.dumps`` refuses on the
    int-to-string limit, taking the whole payload down exactly as a
    non-finite float would.  The bit-length gate keeps the exact spelling
    test off every ordinary count (a VA, a size, a span).
    """
    if value.bit_length() <= _JSON_INT_SAFE_BITS:
        return True
    try:
        str(value)
    except ValueError:
        return False
    return True


def _plain(value: Any) -> Any:
    """*value* as plain JSON-serializable containers.

    A snapshot is frozen (tuples and ``MappingProxyType``), and ``json.dumps``
    refuses a mapping proxy — so every value travelling into a response is
    thawed here, in one place, rather than at each call site.  Tuples become
    lists, which is what the JSON arrays they replace always were.

    A non-finite float becomes ``None`` here for the same reason: JSON has no
    spelling for one, ``json.dumps`` writes the ``NaN`` / ``Infinity`` tokens
    anyway, and every parser outside Python rejects the body, so one figure a
    hand edit or a divide-by-zero left in a document would take the whole
    payload down with it.  ``null`` is the answer both renderers already read
    as "no figure" (``potato._similarity_pct`` leaves it alone, and the SPA
    tests ``== null``).

    An int past the int-to-string digit limit becomes ``None`` for the same
    reason: ``json.dumps`` raises ``ValueError`` spelling one (see
    :func:`_json_spellable_int`), and every derived sum a document can push
    past that limit — a section's covered bytes over cells of ``10**4299``
    each — would otherwise take the payload the same way.

    A lone surrogate becomes U+FFFD for the same reason: ``ensure_ascii=False``
    (:func:`cells_json`) emits the surrogate literally, and the strict
    ``.encode("utf-8")`` that follows raises ``UnicodeEncodeError``, taking
    the whole payload down.  ``ensure_ascii=True`` escapes it instead, so
    every other path survived; sanitizing here makes the two agree.
    """
    # Exact-type dispatch first: nearly every value in a payload is a
    # plain str/int/float/bool/None, and a chain of isinstance checks (incl.
    # the ``tuple | list`` union, allocated per call) made each scalar pay
    # up to five isinstance probes.  Measured 2-3x on scalar-heavy dicts.
    # Subclasses fall through to the isinstance arms below unchanged.
    exact = type(value)
    if exact is str:
        # ASCII holds no surrogate, so the substitution is the identity on
        # it; skip the regex pass over every cell name in the payload.
        return value if value.isascii() else _SURROGATE_RE.sub("\ufffd", value)
    if exact is int:
        return value if _json_spellable_int(value) else None
    if exact is float:
        return value if math.isfinite(value) else None
    if exact is bool or value is None:
        return value
    if exact is tuple or exact is list:
        return [_plain(item) for item in value]
    if isinstance(value, Mapping):
        return {_plain_key(key): _plain(item) for key, item in value.items()}
    if isinstance(value, str):
        return value if value.isascii() else _SURROGATE_RE.sub("\ufffd", value)
    if isinstance(value, (tuple, list)):
        return [_plain(item) for item in value]
    if isinstance(value, float) and not math.isfinite(value):
        return None
    if isinstance(value, int) and not isinstance(value, bool) and not _json_spellable_int(value):
        return None
    return value


def _plain_key(key: Any) -> Any:
    """A dict *key* as a hashable plain value.

    ``_plain`` thaws tuples into lists, which is unhashable, so a tuple key
    would make the rebuilt dict raise ``TypeError``.  JSON object keys are
    strings, so a non-string key takes its plain string spelling; a string
    key keeps the surrogate sanitizer above.
    """
    if isinstance(key, str):
        return _plain(key)
    if isinstance(key, (int, float)) and not isinstance(key, bool):
        # A non-finite float key has no JSON spelling either; ``json.dumps``
        # would write it as a string key, so keep the same shape.
        if isinstance(key, float) and not math.isfinite(key):
            return repr(key)
        # An int key past the digit limit raises out of ``json.dumps`` the
        # same way (the key is spelled as a string there), and its ``repr``
        # raises here — so it takes a fixed spelling naming the refusal
        # instead of the int.
        if isinstance(key, int) and not _json_spellable_int(key):
            return "<int past the JSON digit limit>"
        return key
    if key is None or isinstance(key, bool):
        return key
    return repr(_plain(key))


def _measure(value: Any) -> int | float | None:
    """A document's COUNT as the number the wire declares, or ``None``.

    ``byte_delta``, ``diff_lines`` and ``reg_delta`` are measurements of a
    quantity (bytes, lines, registers), so both renderers add their unit to
    them and the SPA groups their digits: ``web/app/api.ts``'s
    ``LastVerifyPayload`` declares every one ``number | null`` and
    ``CoveragePanel`` calls ``count()`` on it, while Potato Mode prints
    ``{byte_delta}B``.  rebrew's reader stores these rows RAW, so a document
    can spell one as a string, and a string a renderer treats as a count is
    worse than a missing figure: the SPA answers ``"nan"`` where a number
    belongs and ``"87.3".toLocaleString()`` reads ``8,730`` beside Potato's
    ``87.3``, while a non-finite float ``_plain`` only blanks is still
    formatted into the page by Potato's own ``f`` string.

    So the type is settled HERE, in the one function that builds the payload,
    the way the wire settles every other figure: a bool is not a count, a
    number that is not finite is no figure, and a document's spelling of
    something that is not a number is ``None`` -- the value both renderers
    already read as "nothing to show".

    ``similarity`` is deliberately NOT coerced: it is a fraction a caller may
    legitimately store as a string, and ``potato._similarity_pct`` /
    ``format.similarityPct`` are the documented scaling for it.
    """
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    # cast: _plain is the JSON-shape boundary and is typed Any, but the
    # isinstance above has already settled this to a finite int | float.
    return cast("int | float | None", _plain(value))


def _cell_offset(value: Any) -> Any:
    """One cell offset for the wire: a spellable plain int verbatim, else ``_plain``.

    Module-level rather than a closure inside :func:`cell_json`: the closure
    was rebuilt per cell over a 40k-cell section, the largest payload the
    dashboard sends, and hoisting it measured that cold ``/data`` build a
    quarter faster with identical bytes.  A plain int takes the spellable
    test inline; any other type takes ``_plain``, as the string arms take it
    for a non-``str`` (a str stays a str, a bool stays a bool), so a
    hand-built cell keeps the old answer element for element.
    """
    if type(value) is int:
        return (
            value
            if value.bit_length() <= _JSON_INT_SAFE_BITS or _json_spellable_int(value)
            else None
        )
    return _plain(value)


def cell_json(
    cell: Cell, library: frozenset[str] = frozenset(), *, _fast_empty_library: bool = False
) -> dict[str, Any]:
    """One coverage cell as the SPA and Potato Mode read it.

    The optional keys are OMITTED rather than null, and every consumer reads
    them with a truthiness test, so absent and null are the same thing to
    them.  Keeping the omission keeps the served bytes of a multi-megabyte
    payload down.  *library* (:func:`library_keys`) paints a cell naming a LIBRARY
    row as ``library``; the ops replies pass none and keep rebrew's state.

    ``_fast_empty_library`` is :func:`cells_json`'s private fast path: with
    an empty *library* the painted state is ``cell.state`` verbatim, so the
    call and its branch are skipped.  It is keyword-only and never passed
    by other callers, so the two spellings stay one object builder.
    """
    # The int arm of `_plain`, inlined for the offsets: rebrew's reader
    # coerces them with no range bound, and a hex spelling past the
    # int-to-string digit limit is valid TOML whose spelling `json.dumps`
    # refuses, so an unspellable offset reads as null (no figure) rather
    # than taking the whole payload down — the same answer `_plain` gives
    # a derived sum.  The bit-length gate keeps ordinary offsets off the
    # exact test (see `_json_spellable_int`): it is spelled inline here
    # (and below) rather than through that helper, and only an offset at
    # or past the safe bound reaches the helper's exact test, because a
    # Python call plus `bit_length` per offset was a third of a 40k-cell
    # section's serialisation for a predicate whose answer is `True` for
    # every offset a real image carries.
    plain = _plain

    start_value = cell.start
    end_value = cell.end
    span_value = cell.span
    obj: dict[str, Any] = {"start": _cell_offset(start_value), "end": _cell_offset(end_value)}
    # The default span is not spelled: every reader defaults a missing span
    # to 1 (the SPA's `cell.span ?? 1`, Potato's `cell.get("span", 1)`), and
    # most cells carry it, so spelling it cost ~9 B raw per cell on the
    # largest payload the dashboard sends.  Only the plain int 1 is omitted;
    # any other value -- including a non-int a hostile document spelled --
    # keeps its key so the readers' own coercion still sees it.
    if not (type(span_value) is int and span_value == 1):
        obj["span"] = _cell_offset(span_value)
    # `state` is a vocabulary word (rebrew's KNOWN_CELL_STATES plus
    # "library"): ASCII, surrogate-free, finite by construction, so the
    # `_plain` sanitizer is the identity on it and per cell over a 40k-cell
    # section it was a call plus an `isascii()` scan for nothing.  The one
    # spelling that construction does not reach is a state no reader
    # canonicalised -- an unknown state word a document (or a hand-built
    # cell) spelled with a lone surrogate: ``cells_json`` serialises with
    # ``ensure_ascii=False``, so the strict encode in ``_dumps_with_cells``
    # raised on it and took the whole ``/data`` payload down, where every
    # other string field here is sanitised.  Known states are ASCII, so
    # the ``isascii()`` lane below is the identity on them and the
    # surrogate arm only pays on the spelling that needs it.
    state = cell.state if _fast_empty_library else painted_state(cell, library)
    obj["state"] = state if type(state) is str and state.isascii() else plain(state)
    # The string arm of `_plain`, inlined: `Cell.functions` is a
    # `tuple[str, ...]` and `label`/`parent_function` are `str` (rebrew
    # coerces both at load), so the per-element `_plain` walk over a
    # 40k-cell section was function-call and `isinstance`-chain overhead
    # around the same `isascii()` test this spells out.  A value that is
    # not a plain `str` still takes `_plain`, so a hand-built cell keeps
    # the old answer element for element.
    if cell.functions:
        obj["functions"] = [
            name if type(name) is str and name.isascii() else plain(name) for name in cell.functions
        ]
    if cell.label:
        obj["label"] = (
            cell.label if type(cell.label) is str and cell.label.isascii() else plain(cell.label)
        )
    if cell.parent_function:
        obj["parent_function"] = (
            cell.parent_function
            if type(cell.parent_function) is str and cell.parent_function.isascii()
            else plain(cell.parent_function)
        )
    return obj


def cells_json(cells: Sequence[Cell], library: frozenset[str] = frozenset()) -> str:
    """One section's cells as a JSON array in spatial order.

    A section's cells arrive in spatial order (the writer sorts them), and
    the array is serialized once so the response builder can splice the text
    instead of re-encoding it.  ``ensure_ascii=False`` emits UTF-8 rather
    than escapes.
    """
    # One builder for both arms: ``cell_json`` with the empty-library fast
    # path only skips ``painted_state``'s empty-library branch, which cannot
    # reach the output. Key order and span omission live in that one
    # spelling, so the arms cannot drift apart as two hand copies did.
    return json.dumps(
        [cell_json(cell, library, _fast_empty_library=not library) for cell in cells],
        ensure_ascii=False,
        separators=(",", ":"),
    )


def function_json(fn: Function) -> dict[str, Any]:
    """The function-detail object, one key per ``functions`` column.

    A coverage document always carries every column, so the shape is the
    full one (including ``updated_by``/``updated_at``).
    """
    # The int fields take the `_plain` int arm (see `cell_json`): a VA,
    # size or offset past the digit limit reads as null instead of raising
    # out of `json.dumps` and taking the whole detail/batch payload down.
    # The string fields take `_plain` for the same reason (see `_plain`):
    # a lone surrogate in a name or blocker became U+FFFD there, and raw
    # here `json.dumps(..., ensure_ascii=False)` spelled it literally and
    # the strict `.encode("utf-8")` that follows raised, taking the whole
    # detail/batch payload down where `cells_json` survived. `status` is
    # canonicalised first (rebrew's fold), then plain-ed like every other
    # string, so a surrogate it carries meets the same sanitizer.
    return {
        "va": _plain(fn.va),
        "name": _plain(fn.name),
        "vaStart": _plain(fn.vaStart),
        "size": _plain(fn.size),
        "fileOffset": _plain(fn.fileOffset),
        "status": _plain(canonical_fn_status(fn)),
        "module": _plain(fn.module),
        "cflags": _plain(fn.cflags),
        "symbol": _plain(fn.symbol),
        "markerType": _plain(fn.markerType),
        "ghidra_name": _plain(fn.ghidra_name),
        "list_name": _plain(fn.list_name),
        "is_thunk": _plain(fn.is_thunk),
        "is_export": _plain(fn.is_export),
        "sha256": _plain(fn.sha256),
        "files": _plain(list(fn.files)),
        "detected_by": _plain(list(fn.detected_by)),
        "size_by_tool": _plain(fn.size_by_tool),
        "textOffset": _plain(fn.textOffset),
        "blocker": _plain(fn.blocker),
        "blockerDelta": _plain(fn.blockerDelta),
        "size_reason": _plain(fn.size_reason),
        "similarity": _plain(fn.similarity),
        "updated_by": _plain(fn.updated_by),
        "updated_at": _plain(fn.updated_at),
    }


def global_json(gl: Global) -> dict[str, Any]:
    """The global-detail object, one key per ``globals`` column.

    ``isGlobal`` is the discriminator the batch and detail responses have always
    carried, so a client can tell a data symbol from a function without a second
    request.
    """
    # String fields take `_plain` like `function_json`'s: a lone surrogate
    # in a name, decl or owner list would otherwise reach a strict UTF-8
    # encode raw here and take the batch/detail payload down.
    return {
        "va": _plain(gl.va),
        "name": _plain(gl.name),
        "decl": _plain(gl.decl),
        "files": _plain(list(gl.files)),
        "owners": _plain(list(getattr(gl, "owners", ()))),
        "storage_kind": _plain(getattr(gl, "storage_kind", "object")),
        "backing": _plain(getattr(gl, "backing", "")),
        "referenced_in": _plain(list(getattr(gl, "referenced_in", ()))),
        "declared_in": _plain(list(getattr(gl, "declared_in", gl.files))),
        "module": _plain(gl.module),
        "size": _plain(gl.size),
        "isGlobal": 1,
        "status": _plain(gl.status),
    }


def _name_match[NamedRow: (Function, Global)](
    index: NameIndex[NamedRow], value: str
) -> NamedRow | None:
    """The first row whose ``name`` equals *value*, else the first folded match.

    One definition for both arrays, so a function and a global cannot resolve a
    name two different ways.

    Byte equality first, then the folded comparison, which is the order the SQL
    lookup used: the exact spelling resolves without paying the fold, and only a
    miss falls through to the NFC + case fold that makes the NFD spelling a user
    pastes open the row the search matched.  Both arms are dict lookups into
    :func:`_name_index`; walking the rows instead folded every name on the
    target on a miss, which a 404 paid in full on both arrays.
    """
    found = index.exact.get(value)
    if found is not None:
        return found
    return index.folded.get(fold_text(value))


#: The two maps a name lookup reads, built once per snapshot: the exact
#: spelling, and the folded one.  A repeated name keeps the FIRST row, which is
#: what the linear scan this replaced returned.
class NameIndex[NamedRow: (Function, Global)](NamedTuple):
    """Both name maps for one snapshot: exact spelling, and folded."""

    exact: Mapping[str, NamedRow]
    #: Keyed by :func:`fold_text` of the name, which is ``None`` only for an
    #: absent name; a NULL key can never be looked up (the query value is a
    #: ``str`` that folds to a ``str``), so it is unreachable rather than a
    #: silently-wrong answer.
    folded: Mapping[str | None, NamedRow | None]


def _name_index[NamedRow: (Function, Global)](
    snap: CoverageSnapshot, kind: SnapshotIndexKind, rows: Sequence[NamedRow]
) -> NameIndex[NamedRow]:
    """The :class:`NameIndex` over *rows*, memoized per snapshot and kind.

    Bounded by :data:`_SNAPSHOT_INDEX_MAX` and dropped with the other
    snapshot indices, so a name lookup cannot pin a snapshot of its own.
    """

    def build() -> NameIndex[NamedRow]:
        exact: dict[str, NamedRow] = {}
        folded: dict[str | None, NamedRow | None] = {}
        # One read of `name` and one resolved fold per row, bound here
        # rather than per row: this build walks every row of the snapshot,
        # and the same name feeds both maps.
        fold = fold_text
        for row in rows:
            name = row.name
            exact.setdefault(name, row)
            folded.setdefault(fold(name), row)
        # Frozen like every other published index: the NamedTuple is shared
        # by every concurrent lookup, and its two maps are the memo.
        return NameIndex(MappingProxyType(exact), MappingProxyType(folded))

    return _snapshot_index(snap, kind, build)


def functions_by_name(snap: CoverageSnapshot) -> NameIndex[Function]:
    """``functions`` indexed by name, one index per snapshot."""
    return _name_index(snap, "functions_by_name", snap.functions)


def globals_by_name(snap: CoverageSnapshot) -> NameIndex[Global]:
    """``globals`` indexed by name, one index per snapshot."""
    return _name_index(snap, "globals_by_name", snap.globals)


def lookup_function(snap: CoverageSnapshot, value: str) -> Function | None:
    """The function *value* names, as a VA first and then as a name.

    ONE resolution order for the /functions/<va> route and both Potato Mode
    detail panels: callers name a function by VA ("0x10001000") or, for legacy
    cells, by the symbol outright.  A VA-shaped entry that matches no row still
    falls through to the name lookup, so the route and the panels cannot
    disagree about what a value names.

    The VA arm is an index hit on the snapshot; the name arms are index hits
    too (:func:`functions_by_name`), so neither costs a walk of the target's
    rows.
    """
    for candidate in parse_va_candidates(value):
        found = snap.functions_by_va.get(candidate)
        if found is not None:
            return found
    return _name_match(functions_by_name(snap), value)


def lookup_global(snap: CoverageSnapshot, value: str) -> Global | None:
    """:func:`lookup_function` over the globals array."""
    index = globals_by_va(snap)
    for candidate in parse_va_candidates(value):
        found = index.get(candidate)
        if found is not None:
            return found
    return _name_match(globals_by_name(snap), value)


#: The by-VA indices a snapshot does not carry, keyed by its identity.
#: rebrew's snapshot has ``functions_by_va`` and nothing for globals or
#: ``verify_results``, and the batch endpoint and the cell-detail panel both
#: walk those arrays per request: a 500-VA batch against 50k globals was
#: 25M comparisons, and one cell click was a full scan of the verify rows.
#: Entries hold the snapshot they were built from, which is what makes
#: ``id()`` a sound key: the object is pinned, so its id cannot be reused by
#: a later one while the entry lives.  A snapshot is ``slots=True`` and its
#: fields are mapping proxies, so a ``WeakKeyDictionary`` cannot key it and a
#: field-derived hash cannot be computed; holding the object is the only sound
#: alternative, which is what makes the bound a memory bound as well as a
#: cache bound.
# A plain Lock: _snapshot_index decides under it and builds outside it,
# including the same-kind re-entry below (whose inline build must not run
# under it: that build may read another kind's index, park on that kind's
# builder event, and the other builder then cannot take this lock to
# publish -- a cross-thread deadlock the RLock widened into visibility).
_SNAPSHOT_INDEX_LOCK = threading.Lock()
#: The derived value of any kind, so one bounded store holds the by-VA
#: mappings and the name indices alike; :func:`_snapshot_index` casts it back
#: to the type its builder produced.
_SNAPSHOT_INDEX: dict[tuple[int, str], tuple[CoverageSnapshot, Any]] = {}

#: Every kind :func:`_snapshot_index` is asked for.  The bound is written as a
#: function of this rather than as a literal, because the two constraints are
#: different and a literal can only satisfy one of them by luck:
#:
#: 1. ONE snapshot's whole working set must fit, or the memo misses on every
#:    pass and the store is pure overhead.  A page that searches, opens a cell
#:    and hits the batch endpoint touches every kind, and the four-entry bound
#:    this replaces evicted the first two on every sweep: the second identical
#:    pass rebuilt all six, re-folding every row of a 50k-function array each
#:    time, so the memo cost what it was written to save.  A bound under this
#:    is a cache that cannot hit, which is worse than no cache because it reads
#:    as one.
#: 2. Enough for TWO snapshots, so the build that supersedes the one a request
#:    is serving has somewhere to land while the old one is still being read.
#:    Entries hold their snapshot, so this is also what bounds how many
#:    snapshots the process retains.
#:
#: The list is the type of the kind parameter, so a call site naming an unlisted
#: kind fails the type check rather than shrinking the bound below (1).
SnapshotIndexKind = Literal[
    "folded_functions",
    "folded_globals",
    "folded_va_functions",
    "folded_va_globals",
    "function_rows",
    "functions_by_name",
    "functions_by_status",
    "globals_by_name",
    "globals_by_va",
    "library_keys",
    "search_index",
    "status_rows",
    "summary",
    "verify_by_va",
]
_SNAPSHOT_INDEX_KINDS = frozenset(get_args(SnapshotIndexKind))
_SNAPSHOT_INDEX_MAX = 2 * len(_SNAPSHOT_INDEX_KINDS)
#: In-flight builds, key -> (builder thread id, event the builder sets when
#: it publishes or abandons the claim).  Guarded by _SNAPSHOT_INDEX_LOCK.
#: Single-flight, like api's /data claim: a cold snapshot's first herd
#: otherwise folds the same 50k-row index once per waiting thread (measured:
#: 8 builds for 8 threads), paying the whole fold N times to keep one result.
#: The thread id is what keeps a builder that re-enters its own kind (a build
#: that reads the index it is building) from waiting on its own event
#: forever: the nested call sees its own id and builds inline instead, and
#: the outer publish then keeps the first result.
_SNAPSHOT_INDEX_BUILDING: dict[tuple[int, str], tuple[int, threading.Event]] = {}
#: Hard ceiling on in-flight claims, like ``api._DATA_CACHE_BUILDING_MAX``:
#: a claim whose builder was killed between claiming and publishing is
#: reclaimed only by a follower of the SAME key, so claims filed for
#: snapshots a rebuild has since superseded would otherwise accumulate
#: for the life of the process, one per dead build.  At the ceiling a
#: caller builds inline without claiming (the value is a pure fold of the
#: snapshot, so a duplicate build costs time, never correctness) instead
#: of filing a claim nothing will drain.
_SNAPSHOT_INDEX_BUILDING_MAX = 64
#: How long a follower waits for the builder's event before reclaiming a
#: claim whose owner never set it (killed between claiming and publishing,
#: so no ``finally`` will ever release it).  Bounded on the clock seam like
#: ``api._DATA_CACHE_BUILD_WAIT_SECONDS``: an unbounded ``event.wait()``
#: parked every follower of a dead builder forever, and every later
#: request for the same (snapshot, kind) joined that park.
_SNAPSHOT_INDEX_BUILD_WAIT_SECONDS = 30.0
_SNAPSHOT_INDEX_BUILD_WAIT_SLICE_SECONDS = 0.05


def _snapshot_index[IndexT](
    snap: CoverageSnapshot, kind: SnapshotIndexKind, build: Callable[[], IndexT]
) -> IndexT:
    """The memo for *kind* over *snap*, building it on the first call."""
    key = (id(snap), kind)
    # One lock hold for the hit path: the get and the metrics.touch it publishes
    # both mutate the store's shape, so splitting them let two threads'
    # touches interleave and drop an entry a concurrent reader just read.
    # The lock is uncontended on the hot path (a dict get under a mutex),
    # so the second acquisition bought no isolation.
    # ``threading.get_ident()`` and the claim's ``Event`` are only consulted
    # on a miss (the claim path below), so neither is paid for on a hit:
    # ``Event()`` alone measured ~580 ns against ~40 ns for the dict get
    # that decides the hit, and this memo is read on every search, lookup
    # and stats request.  ``ident``/``event`` are bound lazily under the
    # lock on the miss arms that need them.
    ident: int | None = None
    event: threading.Event | None = None
    while True:
        inline = False
        with _SNAPSHOT_INDEX_LOCK:
            hit = _SNAPSHOT_INDEX.get(key)
            if hit is not None:
                metrics.touch(_SNAPSHOT_INDEX, key)
                return cast(IndexT, hit[1])
            # Miss: resolve the thread identity once (the hit arm above is
            # the hot path and never pays it); a follower looping back here
            # reuses the cached value.
            if ident is None:
                ident = threading.get_ident()
            claim = _SNAPSHOT_INDEX_BUILDING.get(key)
            if claim is None and len(_SNAPSHOT_INDEX_BUILDING) >= _SNAPSHOT_INDEX_BUILDING_MAX:
                # At the claim ceiling (dead claims this key's followers
                # will never reclaim): build inline, unclaimed, like the
                # re-entrant arm below, rather than growing the map.
                inline = True
                owner = False
            elif claim is None:
                event = threading.Event()
                _SNAPSHOT_INDEX_BUILDING[key] = (ident, event)
                owner = True
            elif claim[0] == ident:
                # This thread is already building this key above us on the
                # stack: waiting would park the builder on its own event.
                # Build inline, but only after the lock is released below:
                # running the build under the lock parked this thread on
                # another kind's builder event while holding the lock that
                # builder needs to publish, deadlocking both threads.
                inline = True
                owner = False
            else:
                event = claim[1]
                owner = False
        if inline:
            built = build()
            return cast(IndexT, MappingProxyType(built)) if isinstance(built, dict) else built
        if not owner:
            # Bounded on the clock seam, like api's /data follower: a builder
            # killed between claiming and publishing never sets the event and
            # no finally will ever wake this follower, so an unbounded wait
            # parked every later request for this key forever.  On expiry
            # reclaim only if the claim still names the dead event; a newer
            # claim belongs to a live builder and is left alone (the loop
            # re-reads it and follows that one instead).
            deadline = clock.monotonic() + _SNAPSHOT_INDEX_BUILD_WAIT_SECONDS
            if not clock.wait_event(
                cast(threading.Event, event), deadline, _SNAPSHOT_INDEX_BUILD_WAIT_SLICE_SECONDS
            ):
                with _SNAPSHOT_INDEX_LOCK:
                    current = _SNAPSHOT_INDEX_BUILDING.get(key)
                    if current is not None and current[1] is event:
                        del _SNAPSHOT_INDEX_BUILDING[key]
            continue
        try:
            index = build()
            # Freeze a dict index before it is published: the memo hands the
            # SAME object to every concurrent caller, and a bare dict lets
            # any one of them mutate (or resize mid-iteration by another,
            # raising RuntimeError in the reader) the table every other
            # thread is reading. ``_summary``/``by_status`` already copied
            # defensively at their call sites; the freeze makes the
            # guarantee the store's, at the one publication point.
            if isinstance(index, dict):
                index = cast(IndexT, MappingProxyType(index))
        except BaseException:
            with _SNAPSHOT_INDEX_LOCK:
                current = _SNAPSHOT_INDEX_BUILDING.get(key)
                if current is not None and current[1] is event:
                    del _SNAPSHOT_INDEX_BUILDING[key]
            cast(threading.Event, event).set()
            raise
        with _SNAPSHOT_INDEX_LOCK:
            current = _SNAPSHOT_INDEX_BUILDING.get(key)
            if current is not None and current[1] is event:
                del _SNAPSHOT_INDEX_BUILDING[key]
            hit = _SNAPSHOT_INDEX.get(key)
            if hit is None:
                metrics.evict_oldest(_SNAPSHOT_INDEX, _SNAPSHOT_INDEX_MAX)
                _SNAPSHOT_INDEX[key] = (snap, index)
                stored = index
            else:
                stored = cast(IndexT, hit[1])
        cast(threading.Event, event).set()
        return stored


def folded_row_columns(
    snap: CoverageSnapshot, rows: Sequence[Any]
) -> Mapping[int, tuple[str, str, str, str]]:
    """``id(row) -> (folded name, folded symbol, folded vaStart, folded decimal VA)`` for *rows*.

    Every server-side search compares the same three columns of every row
    through :func:`fold_match_folded`, which re-folds each one — an NFC
    normalization plus a ``casefold`` — on every keystroke.  The rows are
    frozen for the snapshot's life, so those folds are pure functions of the
    snapshot and are computed once here; a search loop then pays a substring
    test per column instead of a fold plus the test.

    Keyed by ``id(row)``, the same soundness argument the by-VA store makes:
    the entry holds the snapshot, which holds the rows, so an id cannot name a
    newer row while the entry lives.  A caller iterates its own FILTERED list
    and looks each row up, so the pairing survives a filter the memo never saw.

    *rows* is the snapshot's own array (``snap.functions`` or
    ``snap.globals``); it selects which derived table is built, and the memo
    holds the table rather than the caller's list, so a differently filtered
    list costs no second derivation.
    """

    def build(source: Sequence[Any]) -> Mapping[int, tuple[str, str, str, str]]:
        # fold_text(None) is None and fold_text("") is "" — the `or ""` kept
        # here is not dead, it is what maps a NULL column to the empty string
        # no non-empty term matches (the COALESCE answer). Passing the
        # attribute through None first keeps that for a row that lacks the
        # attribute entirely. The decimal VA is folded once here too: the
        # search loops used to build `str(va)` and fold it per row per
        # keystroke, which is the same pure function of the frozen row.
        # Bound once per build, not resolved per row: this runs over every
        # row of the snapshot on the first search, and a global lookup plus
        # a builtin lookup per column per row is the build's whole cost on
        # the ASCII names that dominate it. Same folds, same order.
        fold = fold_text
        get = getattr
        return {
            id(row): (
                fold(get(row, "name", None)) or "",
                fold(get(row, "symbol", None)) or "",
                fold(get(row, "vaStart", None)) or "",
                fold(str(get(row, "va", 0))) or "",
            )
            for row in source
        }

    if rows is snap.functions:
        return _snapshot_index(snap, "folded_functions", lambda: build(snap.functions))
    return _snapshot_index(snap, "folded_globals", lambda: build(snap.globals))


def folded_va_columns(snap: CoverageSnapshot, rows: Sequence[Any]) -> Mapping[int, tuple[str, str]]:
    """``id(row) -> (folded "0x%08x" spelling, folded bare "0x%x" spelling)``.

    The two address spellings every address-matching search compares, folded
    once per row rather than once per row per keystroke.  It is the same
    argument :func:`folded_row_columns` makes, over the same rows and under
    the same ``id(row)`` key, so a caller already holding that table holds
    these.

    Built apart from the name columns, and only when a term can match a hex
    address at all: formatting and folding two strings per row is wasted work
    for the common case, a name the reader typed, and
    :func:`fold_can_match_hex` is what decides that.

    *rows* selects the derived table, exactly as it does in
    :func:`folded_row_columns`: the two arrays get one memo each, because a
    function VA and a global VA live in the same ``id()`` space and one table
    would answer for the wrong rows.
    """
    if rows is snap.functions:
        return _snapshot_index(
            snap, "folded_va_functions", lambda: _folded_va_table(snap.functions)
        )
    return _snapshot_index(snap, "folded_va_globals", lambda: _folded_va_table(snap.globals))


def _folded_va_table(rows: Sequence[Any]) -> Mapping[int, tuple[str, str]]:
    """``id(row) -> (folded padded, folded bare)`` hex spellings of ``row.va``."""
    out: dict[int, tuple[str, str]] = {}
    # Bound once per build: this walks every row of the snapshot.
    get = getattr
    spell = hex_addr
    for row in rows:
        raw_va = get(row, "va", 0)
        # ``int()`` truncates a float (1.9 -> 1) and reads ``True`` as 1, so a
        # non-int VA would spell a different row's address. A row the reader
        # produced always carries an int; anything else spells as 0 here
        # rather than at another row's address.
        va = raw_va if isinstance(raw_va, int) and not isinstance(raw_va, bool) else 0
        # hex_addr is pure hex digits plus '0x': NFC and casefold are
        # identity on this alphabet (digits, a-f, x), so fold_text would
        # only re-allocate the same string. Spell directly. The fast arm
        # holds only inside the unsigned 64-bit range the mask spells: a
        # negative or wider VA reads at the helper's width, so the mask
        # never truncates one.
        if 0 <= va < (1 << 64):
            padded = f"0x{va & 0xFFFFFFFFFFFFFFFF:08x}"
            bare = f"0x{va:x}"
        else:
            padded = spell(va)
            bare = spell(va, 0)
        out[id(row)] = (padded, bare)
    return out


def globals_by_va(snap: CoverageSnapshot) -> Mapping[int, Global]:
    """``globals`` indexed by VA, one entry per snapshot.

    A repeated VA keeps the FIRST row, which is what the linear scan this
    replaced returned.
    """

    def build() -> dict[int, Any]:
        index: dict[int, Any] = {}
        for gl in snap.globals:
            index.setdefault(gl.va, gl)
        return index

    return _snapshot_index(snap, "globals_by_va", build)


def folded_columns_match(columns: tuple[str, str, str, str], needle: str) -> bool:
    """Whether *needle* occurs in any of a row's FOLDED name columns.

    The same three substring tests :func:`fold_match_folded` runs — over text
    folded once for the snapshot by :func:`folded_row_columns` instead of once
    per row per keystroke.  An absent column folded as the empty string, which
    no non-empty term matches, so this is the answer the fold-then-test path
    gives.

    ONE definition, because the API function list (``api._filtered_functions``)
    and the Potato function list and grid (``potato._search_functions``,
    ``potato._render_function_list``) all select on the same three folded
    columns of the same frozen rows: three copies of three substring tests is
    three chances to disagree about which columns a search covers.  Every arm
    is an ``in`` test, so the order the columns are tried in cannot change the
    answer — only how many of them a row that misses has to pay.
    """
    return needle in columns[0] or needle in columns[1] or needle in columns[2]


def folded_decimal_match(columns: tuple[str, str, str, str], needle: str) -> bool:
    """Whether *needle* occurs in the row's folded decimal VA column.

    The fourth column :func:`folded_row_columns` folds once per snapshot,
    so the API function list no longer builds ``str(va)`` and folds it per
    row per keystroke. Whether the arm runs at all is the caller's
    :func:`fold_can_match_decimal` answer, not this predicate's: a term no
    decimal spelling can hold cannot be a substring of one anyway, but
    skipping the test is the guard that keeps a name search from paying it.
    """
    return needle in columns[3]


def function_rows(snap: CoverageSnapshot) -> tuple[Any, ...]:
    """``snap.functions`` without the data-marker rows, memoized per snapshot.

    The data-marker rows (:data:`DATA_MARKER_TYPES`) live in the functions
    array but are data, not functions, and BOTH function-list surfaces drop
    them — the API list endpoint (``api._filtered_functions``) and Potato Mode
    (``potato._render_function_list``) — so this is the one place the predicate
    runs, and the two surfaces cannot list different rows.

    It is a memo because the rows are frozen for the snapshot's life and the
    filter is a per-request step: the SPA's search box is one request per
    keystroke, so the API endpoint ran the marker predicate over every row of a
    40,000-function target on every character typed, to drop a set that cannot
    change until the next build.  Potato Mode already kept its own copy of this
    tuple for exactly that reason; two memos of one derivation were two things
    to keep in step, so this is the one and Potato's is gone.

    A tuple, because callers sort in place and the cached rows are shared by
    every request that reads the snapshot.  Keyed through :func:`_snapshot_index`
    on the same ``id(snap)`` the by-VA indices use, for the same soundness
    reason: the entry holds the snapshot, which holds the rows, so an id
    cannot name a newer object while the entry lives.
    """
    return _snapshot_index(
        snap,
        "function_rows",
        lambda: tuple(fn for fn in snap.functions if not _is_data_marker(fn)),
    )


def status_rows(snap: CoverageSnapshot) -> Mapping[str, tuple[Any, ...]]:
    """``canonical status -> function_rows`` for *snap*, memoized per snapshot.

    The ``?status=`` arm of the function list canonicalized every row's status
    on every keystroke — a function call plus a cached fold per row of a
    40,000-function target — for a grouping that cannot change until the next
    build.  Measured at that scale: the status-only pass falls from ~3 ms to a
    tuple copy, and a status-plus-search pass from ~7.5 ms to the search alone
    over the matching subset (~4.5 ms).  Rows keep ``function_rows`` order, so
    a subset answers in the order the unfiltered pass would have returned them.

    Built over :func:`function_rows`, not ``snap.functions``, so the marker
    drop the counts apply is the same drop the list applies.  Tuples, because
    callers sort and paginate the result in place and the cached rows are
    shared by every request that reads the snapshot.
    """

    def build() -> dict[str, tuple[Any, ...]]:
        grouped: dict[str, list[Any]] = {}
        for fn in function_rows(snap):
            grouped.setdefault(canonical_fn_status(fn), []).append(fn)
        return {status: tuple(rows) for status, rows in grouped.items()}

    return _snapshot_index(snap, "status_rows", build)


def verify_by_va(snap: CoverageSnapshot) -> Mapping[int, Mapping[str, Any]]:
    """``verify_results`` indexed by VA, one entry per snapshot.

    A row whose ``va`` is not an int cannot be a match for an int VA, so it is
    skipped here exactly as the per-request builds did.
    """

    def build() -> dict[int, Any]:
        # ``bool`` is an ``int`` subclass and hashes as 0/1, so ``True`` would
        # index at VA 1 and answer a lookup for the function there.
        return {
            row["va"]: row
            for row in snap.verify_results
            if isinstance(row.get("va"), int) and not isinstance(row.get("va"), bool)
        }

    return _snapshot_index(snap, "verify_by_va", build)


def verify_payload(row: Mapping[str, Any]) -> dict[str, Any]:
    """Shape a ``verify_results`` row as the ``last_verify`` object.

    ONE definition shared by the single-VA and batch endpoints so the two
    response shapes cannot drift apart.  ``similarity`` is passed through as the
    0-1 fraction the writer stores, like ``functions.similarity``; the percent
    scaling belongs to the renderers.  Every key is always present and null when
    the document does not carry the value, which is the shape Potato Mode's
    verify rows read (``fields["reg_delta"] is not None``) and the shape the
    SPA's ``== null`` tests are written against. An empty string is how a
    verify record leaves a figure unmeasured, so it is null here too: served
    as ``""`` it passed both ``is not None`` tests and printed a blank row.

    The three COUNTS go through :func:`_measure` rather than ``figure``, so
    the wire carries the ``number | null`` its own declared type promises no
    matter how the document spelled the value.  ``similarity`` stays on
    ``figure``: it is a fraction a caller may store as a string, and its
    scaling is the renderers' documented job (see :func:`_measure`).
    """

    def figure(key: str) -> Any:
        value = row.get(key)
        return None if value == "" else _plain(value)

    return {
        # `_plain` like every other document string on the wire: a lone
        # surrogate in a hand-edited `verified_at` would otherwise reach a
        # strict UTF-8 encode raw and take the detail payload down.
        "verified_at": _plain(row.get("verified_at") or None),
        "byte_delta": _measure(row.get("byte_delta")),
        "diff_lines": _measure(row.get("diff_lines")),
        "similarity": figure("similarity"),
        "reg_delta": _measure(row.get("reg_delta")),
        "effective_match": bool(row["effective_match"])
        if row.get("effective_match") is not None
        else None,
    }


def load_metadata(snap: CoverageSnapshot) -> dict[str, Any]:
    """The metadata the /data payload carries, rebuilt from the snapshot.

    The TOML writer stores the facts, not the precomputed answers, so the
    ``summary`` blob and ``db_version`` are recomputed here
    (:func:`_summary`, :func:`coverage_version`), while ``function_stats``
    (which rebrew derives at load) and ``paths`` are read straight off the
    document.
    """
    return {
        "db_version": coverage_version(snap),
        "function_stats": _plain(snap.function_stats),
        "summary": _summary(snap),
        "paths": _plain(snap.paths),
    }


# ── Shared caches ──────────────────────────────────────────────────


class _OpenedFileEtag(NamedTuple):
    """One opened file's bytes and the validator hashed from them."""

    raw: bytes
    etag: str


#: ``(path, accepted-encoding key)`` -> the validator for those exact bytes.
#: A code pane re-reads the opened file on every selection. The validator is a
#: hash of the whole file, so hashing it again on an unchanged file repeated
#: the work the previous request had already paid. Entries are dropped oldest
#: first; the cap is a count of files a session actually has open, not a guess
#: at how many the tree holds.
_OPENED_FILE_ETAGS: dict[tuple[str, str], _OpenedFileEtag] = {}
_OPENED_FILE_ETAG_LOCK = threading.Lock()
_OPENED_FILE_ETAG_MAX = 8


def _build_opened_file_etag(path: str, encoding_key: str, raw: bytes) -> str:
    """Hash *raw* into the strong validator for the opened file at *path*.

    The content digest, not the stat: a rewrite of the same length inside one
    timestamp tick leaves the stat alone, and a stat-derived tag would then
    answer 304 for bytes the client never received. *encoding_key* is part of
    the validator because one file compressed two ways is two bodies.
    """
    return safe_etag("repofile", path, encoding_key, hashlib.sha256(raw).hexdigest())


def _opened_file_etag(path: str, encoding_key: str, raw: bytes) -> str:
    """Validator for an opened file, built once and reused until its bytes change.

    The comparison is the bytes themselves. A matching stat is not enough: the
    file can be replaced with the same length at the same timestamp, and the
    validator has to move with the bytes the response is about to send.
    """
    key = (path, encoding_key)
    with _OPENED_FILE_ETAG_LOCK:
        entry = _OPENED_FILE_ETAGS.get(key)
        if entry is not None:
            metrics.touch(_OPENED_FILE_ETAGS, key)
            cached_raw: bytes | None = entry.raw
            cached_etag = entry.etag
        else:
            cached_raw = None
            cached_etag = ""
    if cached_raw is not None and cached_raw == raw:
        return cached_etag
    etag = _build_opened_file_etag(path, encoding_key, raw)
    with _OPENED_FILE_ETAG_LOCK:
        current = _OPENED_FILE_ETAGS.get(key)
        if current is not None and current.raw == raw:
            metrics.touch(_OPENED_FILE_ETAGS, key)
            return current.etag
        metrics.evict_oldest(_OPENED_FILE_ETAGS, _OPENED_FILE_ETAG_MAX)
        _OPENED_FILE_ETAGS[key] = _OpenedFileEtag(raw, etag)
    return etag


#: The byte-to-ASCII gutter table for :func:`_format_hex_dump`: printable
#: bytes pass through, every other byte reads as ``.`` — the old per-byte
#: conditional, computed once so the dump maps the whole buffer in one
#: C-level pass (``bytes.translate``) rather than one Python branch per byte.
#: The value is the printable byte itself or 46 (``.``), index-aligned with
#: the byte it replaces.
_HEX_DUMP_ASCII = bytes(b if 32 <= b < 127 else 46 for b in range(256))


def _format_hex_dump(raw_bytes: bytes, base_offset: int, max_bytes: int | None = 256) -> str:
    """Format bytes as the canonical 16-bytes-per-line hex dump.

    ONE definition shared by the /bytes endpoint's ``hex`` payload and
    Potato Mode's Original Bytes block (the two inline copies had already
    drifted: a single 48-char hex column vs 8+8 byte columns).  Layout:
    8-hex-digit offset, hex bytes in two 8-byte columns, ASCII gutter, all
    lowercase — the same layout and case as the dashboard's client-side dump
    (``web/app/lib/bytes.ts``), so one slice reads the same on both.  *max_bytes*
    caps the dump and appends a ``... (N more bytes)`` tail; ``None`` dumps
    everything.
    """
    # A negative cap is not Python's from-the-end slice: it showed every byte
    # but the last while the tail counted ``len - max_bytes`` past the total
    # (5 more bytes on a 4-byte buffer).  Zero rows is the only reading.
    if max_bytes is not None and max_bytes < 0:
        max_bytes = 0
    data = raw_bytes if max_bytes is None else raw_bytes[:max_bytes]
    lines: list[str] = []
    # Two C-level passes over the whole buffer — ``bytes.hex()`` for the hex
    # columns and one ``translate`` for the gutter — replace the old per-byte
    # ``f"{b:02x}"`` formatting and per-byte branch, which built 16 Python
    # strings plus a 16-char join per line.  The columns are then sliced out
    # of the one hex string, which is the same two-char-per-byte spelling.
    hex_text = data.hex()
    ascii_text = data.translate(_HEX_DUMP_ASCII)
    for i in range(0, len(data), 16):
        row = hex_text[i * 2 : (i + 16) * 2]
        # Split the 2-char hex pairs in one pass.  The pairs are already in
        # hex_text; joining the slices avoids a generator per row (the named
        # win: bytearray / regex split in one C call per row instead of 8
        # Python slice allocations + a generator).
        pairs = [row[j : j + 2] for j in range(0, len(row), 2)]
        if len(pairs) <= 8:
            hex_left = " ".join(pairs)
            hex_right = ""
        else:
            hex_left = " ".join(pairs[:8])
            hex_right = " ".join(pairs[8:])
        ascii_repr = ascii_text[i : i + 16].decode("ascii")
        offset = hex_addr(base_offset + i)[2:]
        lines.append(f"{offset}  {hex_left:<23s}  {hex_right:<23s}  |{ascii_repr}|")
    if max_bytes is not None and len(raw_bytes) > max_bytes:
        lines.append(f"... ({len(raw_bytes) - max_bytes} more bytes)")
    return "\n".join(lines)


# ── Response helpers ───────────────────────────────────────────────

# The two cache policies for DB-derived responses.  NO_STORE: payloads the
# client must never reuse — /api/health, /api/events and the batch POST, none
# of which carries a validator — and the one ETag-less fallback, an
# /api/targets list served from an unreadable DB.  REVALIDATE: the
# ETag-bearing payloads (the SPA shell and the packaged assets, /api/targets,
# /stats, /data, the function list and detail routes, /asm, /bytes, /potato)
# that a browser may keep but must re-verify with If-None-Match every time.
CACHE_NO_STORE = "no-cache, no-store, must-revalidate"
CACHE_REVALIDATE = "no-cache, must-revalidate"
#: Lazy, first-use-only assets (the highlighter, the fonts, the favicon):
#: the same strong ETag still revalidates after the lifetime, but within
#: an hour the browser answers the repeat pane load from its cache with
#: no round trip at all. An hour, not longer: the URLs are not
#: content-hashed, so a package upgrade still lands within the hour, and
#: the ETag keeps the stale window to a revalidation, never stale code.
#: The shell document and its inlined bundle keep CACHE_REVALIDATE: they
#: are what a deploy must reach immediately.
CACHE_SHORT_LIVED = "public, max-age=3600, stale-while-revalidate=86400"


def _finalized(
    resp: BaseResponse, body: bytes, content_type: str, encoding: str, **headers: str
) -> bytes:
    """Set payload headers on *resp* for an already-final *body* and return it."""
    resp.content_type = content_type
    if encoding:
        resp.set_header("Content-Encoding", encoding)
    resp.set_header("Vary", "Accept-Encoding")
    resp.set_header("Content-Length", str(len(body)))
    for k, v in headers.items():
        resp.set_header(k.replace("_", "-"), v)
    return body


def _compressed(body: bytes, content_type: str, **headers: str) -> bytes:
    """Compress body, set response headers, return final body."""
    accept_enc = _header("Accept-Encoding", "")
    body, encoding = compress_payload(body, accept_enc)
    return _finalized(response, body, content_type, encoding, **headers)


def _json_bytes(data: dict[str, Any] | list[Any]) -> bytes:
    """*data* as compact UTF-8 JSON, the one spelling every JSON route sends.

    ``separators=(",", ":")`` and ``ensure_ascii=False`` are the spellings
    :func:`cells_json` and ``api._dumps_with_cells`` already use for the
    ``/data`` payload: the default separators spell a space after every
    colon and comma, and the default ASCII escaping spells every non-ASCII
    code point as a six-byte ``\\uXXXX`` escape (twelve for an astral one),
    which on a function list carrying firmware symbol names is wire weight
    compression only partly recovers.  Values reach here already plain-ed
    by their builders (:func:`_plain` at the snapshot projections), so a
    lone surrogate or a non-finite float cannot arrive unstripped; the
    compact spelling is why they must not: ``ensure_ascii=False`` emits a
    surrogate literally and the strict encode would raise where the
    escaped default survived it.
    """
    return json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _json_ok(data: dict[str, Any] | list[Any] | bytes, **headers: str) -> bytes:
    """Return compressed JSON 200.

    A 2xx that is not 200 is a different status, not an error body, so it
    arrives as an :class:`HTTPResponse` from the caller: the one the regen
    route needs is "your retry names the run happening right now" (202).
    """
    body = data if isinstance(data, bytes) else _json_bytes(data)
    return _compressed(body, "application/json", **headers)


def json_accepted(data: dict[str, Any], **headers: str) -> HTTPResponse:
    """Return compressed JSON 202: accepted, the work is not done yet."""
    body = _json_bytes(data)
    accept_enc = _header("Accept-Encoding", "")
    body, encoding = compress_payload(body, accept_enc)
    resp = HTTPResponse(status=202)
    _finalized(resp, body, "application/json", encoding, **headers)
    resp.body = body
    return resp


def _json_ok_precompressed(body: bytes, encoding: str, **headers: str) -> bytes:
    """Return a JSON 200 from an already-compressed body (no recompression)."""
    return _finalized(response, body, "application/json", encoding, **headers)


# Every JSON error response carries this trio: `error` (human message),
# `code` (stable machine-readable string), `detail` (extra context, often "").
_STATUS_ERROR_CODES: dict[int, str] = {
    400: "bad_request",
    401: "unauthorized",
    403: "forbidden",
    404: "not_found",
    405: "method_not_allowed",
    413: "payload_too_large",
    415: "unsupported_media_type",
    422: "unprocessable_entity",
    429: "rate_limited",
    500: "internal",
    501: "not_implemented",
    503: "db_unavailable",
    # Transport-level refusals: the request never reaches a route, so
    # devserver writes this envelope itself; these spellings are its
    # `_TRANSPORT_ERROR_CODES`, and the two maps are held equal by test.
    408: "request_timeout",
    411: "length_required",
    414: "uri_too_long",
    431: "headers_too_large",
    505: "http_version_not_supported",
}


def json_err(status: int, data: dict[str, Any], **headers: str) -> HTTPResponse:
    """Return a JSON error response, always ``Allow``-headered on a 405.

    Body is always ``{"error": <human message>, "code": <machine code>,
    "detail": <context>}``.  ``code`` defaults to a status-based mapping
    (call sites may override it) and any extra keys in ``data`` (e.g.
    ``retry_after``) are preserved alongside the standard trio.  Extra
    response headers (e.g. ``Retry_After=...``, underscores become dashes)
    ride along for statuses that carry them (429).  A 405 sent without an
    explicit ``Allow`` header falls back to ``OPTIONS`` (the CORS preflight
    catch-all, the one verb every path accepts): the webapp composition
    root passes its probed Allow explicitly, this is only the floor for a
    posture a bare ``recoverage.server`` mount might take.
    """
    body_data: dict[str, Any] = {
        "error": data.get("error", "error"),
        "code": data.get("code", _STATUS_ERROR_CODES.get(status, "internal")),
        "detail": data.get("detail", ""),
    }
    for key, value in data.items():
        if key not in body_data:
            body_data[key] = value
    body = json.dumps(body_data).encode("utf-8")
    accept_enc = _header("Accept-Encoding", "")
    body, encoding = compress_payload(body, accept_enc)
    # Errors must never be cached by intermediaries: a proxy could serve a
    # stale 503 after the DB recovers.
    resp = HTTPResponse(status=status, body=body)
    if status == 405 and "Allow" not in headers and "allow" not in headers:
        headers = {"Allow": "OPTIONS", **headers}
    _finalized(resp, body, "application/json", encoding, Cache_Control="no-store", **headers)
    return resp


#: Reason spellings for the browser-facing error page.  Keyed by status, so
#: the heading is one of these literals and never request text; the request
#: path rides only in the (escaped) detail line below.
HTML_ERROR_TITLES: dict[int, str] = {
    400: "Bad request",
    401: "Access token required",
    403: "Forbidden",
    404: "Not found",
    405: "Method not allowed",
    500: "Internal server error",
}


def html_error(status: int, detail: str = "") -> bytes:
    """The browser error page for a status Bottle would answer as HTML.

    Bottle's default page names no language (3.1.1), carries no ``<main>``
    landmark (1.3.1), ignores the OS theme, and prints the request path
    unescaped -- so the one page a reader lands on for a bad link or a
    failed route announced in the wrong voice, with no landmark to jump to
    and no focus ring on its only link.  This page spells the same facts
    the JSON envelope carries for ``/api/*`` (status, title, detail) in a
    document that is lang-tagged, titled, landmarked and themed like the
    401 page below, which it mirrors: ``light-dark()`` pairs copied from
    the relumea tokens, the relumea mark and the brand faces the 401 page
    loads, both ungated (``_UNGATED_ASSETS``), so a 404 tab is tinted and
    marked as recoverage rather than repainted in the reader's system face
    with the browser's default icon -- the generic error page every other
    dashboard ships, which names no product at all.

    Returns the body bytes and finalizes the thread-local ``response``
    (the ``_compressed`` spelling), never a fresh ``HTTPResponse``: an
    error handler runs inside Bottle's ``_cast``, after ``after_request``
    has stamped the security headers on that response, and ``apply`` on a
    fresh response replaces its header list wholesale -- the CSP, framing
    and request-id headers would be wiped (``TestSecurityHeaders`` pins
    the inert policy on exactly these paths).
    """
    title = HTML_ERROR_TITLES.get(status, "Error")
    # ``detail`` carries the request path (``_api_error`` spells it), and a
    # path decoded surrogateescape-style holds lone surrogates (U+DC80..DCFF)
    # for bytes outside UTF-8: the strict ``.encode()`` below then raises
    # ``UnicodeEncodeError`` out of the error handler itself, turning the 404
    # into a 500.  ``_plain``'s string arm is the wire policy for exactly
    # this (lone surrogate -> U+FFFD, the glyph the browser would have
    # shown for the raw byte), so the detail takes it before escaping.
    detail_text = html.escape(_log_safe(cast("str", _plain(detail))))
    detail_markup = f'<p class="muted">{detail_text}</p>' if detail_text else ""
    body = (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<meta name="color-scheme" content="light dark">'
        '<meta name="theme-color" media="(prefers-color-scheme: light)" content="#fafafa">'
        '<meta name="theme-color" media="(prefers-color-scheme: dark)" content="#0b0b0c">'
        f"<title>recoverage · {status} {title}</title>"
        '<link rel="icon" href="/favicon.svg" type="image/svg+xml">'
        "<style>"
        ":root{color-scheme:light dark}"
        '@font-face{font-family:Archivo;src:url("/archivo.woff2") format("woff2");'
        "font-weight:100 900;font-display:swap}"
        "body{margin:0;min-height:100vh;display:grid;place-items:center;padding:1rem;"
        "box-sizing:border-box;background:light-dark(#fafafa,#0b0b0c);"
        "color:light-dark(#0a0a0b,#ededef);"
        "font:1rem/1.55 Archivo,Arial,Helvetica Neue,Liberation Sans,sans-serif}"
        "main{max-width:32rem;text-align:center}"
        ".mark{display:block;margin:0 auto .75rem}"
        "h1{margin:0 0 .25rem;font-size:1.375rem;line-height:1.14}"
        ".muted{margin:0;color:light-dark(#55585f,#a3a3ab)}"
        "a{color:light-dark(#0f7a42,#3fbf7a)}"
        "a:focus-visible{outline:2px solid light-dark(#0f7a42,#3fbf7a);outline-offset:2px}"
        ".i{fill:light-dark(#0a0a0b,#ededef)}"
        ".u{fill:light-dark(#d5d8de,#3a3a42)}"
        ".a{fill:light-dark(#0f7a42,#3fbf7a)}"
        "</style></head><body><main>"
        '<svg class="mark" width="32" height="32" viewBox="0 0 24 24" aria-hidden="true">'
        '<rect class="i" x="1.5" y="1.5" width="6" height="6" rx="1.5"/>'
        '<rect class="i" x="9" y="1.5" width="6" height="6" rx="1.5"/>'
        '<rect class="a" x="16.5" y="1.5" width="6" height="6" rx="1.5"/>'
        '<rect class="i" x="1.5" y="9" width="6" height="6" rx="1.5"/>'
        '<rect class="u" x="9" y="9" width="6" height="6" rx="1.5"/>'
        '<rect class="u" x="16.5" y="9" width="6" height="6" rx="1.5"/>'
        '<rect class="i" x="1.5" y="16.5" width="6" height="6" rx="1.5"/>'
        '<rect class="u" x="9" y="16.5" width="6" height="6" rx="1.5"/>'
        '<rect class="u" x="16.5" y="16.5" width="6" height="6" rx="1.5"/>'
        "</svg>"
        f"<h1>{status} {title}</h1>{detail_markup}"
        '<p><a href="/">open the dashboard</a></p>'
        "</main></body></html>"
    ).encode()
    response.status = status
    # Compressed on the dynamic path like every other HTML body this package
    # serves: the page is ~2 KB (measured 2,079 B uncompressed on a TRACE
    # 405), comfortably past MIN_COMPRESS_BYTES, and finalizing it at
    # identity made the one response in the set that ignored
    # Accept-Encoding the error page itself — the page a reader lands on
    # when a link is wrong.  `_finalized` still stamps the Vary either way,
    # so an identity answer below the floor keeps the same contract.
    body, encoding = compress_payload(body, _header("Accept-Encoding", ""))
    _finalized(response, body, "text/html; charset=utf-8", encoding, Cache_Control="no-store")
    return body


# ── Token auth ─────────────────────────────────────────────────────

# Optional token auth for the dashboard (--token): when set, every request
# from every peer must present it via Authorization: Bearer <token>, ?token=,
# or the HttpOnly cookie :func:`set_auth_cookie` writes for the page routes
# (both / and /potato; every link on either page is relative, so the cookie is
# what carries the credential past the first click).  There is no loopback
# exemption, which is why --allow-remote pairs with --token rather than
# replacing it.  The expected value lives in ``_SECURITY_POLICY`` beside the
# CORS and Host policy, so a request acts on one configuration's token.


# Deliberately does not echo the expected token.  It is also a page of this
# product, not a generic error screen: it is the first thing a locked-out
# operator sees.  It carries its own <style>, because the stylesheet sits
# behind the same gate: each colour is a `light-dark()` pair copied from the
# relumea tokens the SPA reads (web/app/system/tokens.css: bg, surface, border,
# text, text-muted, accent, border-strong), so it follows the OS theme like
# the dashboard.  The faces are the brand woff2 files, which
# `_UNGATED_ASSETS` serves without the token, over the stacks Potato Mode
# names (potato.SANS_FONT, MONO_FONT).  The relumea mark and the favicon link
# ride the same ungated set: without them this page was the one surface in
# the product with no logo and no tab icon — a stock centred lockout any
# other dashboard could have shipped — while `html_error` below already
# carried both.  TestUnauthorizedPageMatchesTheTokenLayer holds the values
# against that file, and tools/lint_html.py checks the rendered page with Biome.
_UNAUTHORIZED_HTML = (
    b'<!doctype html><html lang="en"><head><meta charset="utf-8">'
    b'<meta name="viewport" content="width=device-width, initial-scale=1">'
    b'<meta name="color-scheme" content="light dark">'
    b'<meta name="theme-color" media="(prefers-color-scheme: light)" content="#fafafa">'
    b'<meta name="theme-color" media="(prefers-color-scheme: dark)" content="#0b0b0c">'
    b"<title>recoverage \xc2\xb7 access token required</title>"
    b'<meta name="description" content="This recoverage dashboard needs an access token.">'
    b'<meta property="og:type" content="website">'
    b'<meta property="og:title" content="recoverage">'
    b'<meta property="og:description" content="This recoverage dashboard needs an access token.">'
    b'<meta property="og:image" content="/og-image.svg">'
    b'<meta property="og:image:type" content="image/svg+xml">'
    b'<meta property="og:image:width" content="1200">'
    b'<meta property="og:image:height" content="630">'
    b'<meta name="twitter:card" content="summary_large_image">'
    b'<meta name="twitter:image" content="/og-image.svg">'
    b'<link rel="icon" href="/favicon.svg" type="image/svg+xml">'
    b"<style>"
    b":root{color-scheme:light dark}"
    b'@font-face{font-family:Archivo;src:url("/archivo.woff2") format("woff2");'
    b"font-weight:100 900;font-display:swap}"
    b'@font-face{font-family:"JetBrains Mono";src:url("/jetbrains-mono.woff2") format("woff2");'
    b"font-weight:400 700;font-display:swap}"
    b"body{margin:0;min-height:100vh;display:grid;place-items:center;padding:1rem;"
    b"box-sizing:border-box;background:light-dark(#fafafa,#0b0b0c);"
    b"color:light-dark(#0a0a0b,#ededef);"
    b"font:1rem/1.55 Archivo,Arial,Helvetica Neue,Liberation Sans,sans-serif}"
    b"main{max-width:32rem;text-align:center}"
    b".mark{display:block;margin:0 auto .75rem}"
    b".i{fill:light-dark(#0a0a0b,#ededef)}"
    b".u{fill:light-dark(#d5d8de,#3a3a42)}"
    b".a{fill:light-dark(#0f7a42,#3fbf7a)}"
    b"h1{margin:0 0 .25rem;font-size:1.375rem;line-height:1.14}"
    b".muted{margin:0;color:light-dark(#55585f,#a3a3ab)}"
    b".small{font-size:.75rem}"
    b"code{font-family:JetBrains Mono,Consolas,Liberation Mono,Courier New,monospace;"
    b"font-size:.875rem}"
    b"pre{display:inline-block;margin:0;padding:.5rem .75rem;border-radius:1px;"
    b"border:1px solid light-dark(#e7e8ec,#28282e);background:light-dark(#ffffff,#131316)}"
    b"</style></head><body><main>"
    b'<svg class="mark" width="32" height="32" viewBox="0 0 24 24" aria-hidden="true">'
    b'<rect class="i" x="1.5" y="1.5" width="6" height="6" rx="1.5"/>'
    b'<rect class="i" x="9" y="1.5" width="6" height="6" rx="1.5"/>'
    b'<rect class="a" x="16.5" y="1.5" width="6" height="6" rx="1.5"/>'
    b'<rect class="i" x="1.5" y="9" width="6" height="6" rx="1.5"/>'
    b'<rect class="u" x="9" y="9" width="6" height="6" rx="1.5"/>'
    b'<rect class="u" x="16.5" y="9" width="6" height="6" rx="1.5"/>'
    b'<rect class="i" x="1.5" y="16.5" width="6" height="6" rx="1.5"/>'
    b'<rect class="u" x="9" y="16.5" width="6" height="6" rx="1.5"/>'
    b'<rect class="u" x="16.5" y="16.5" width="6" height="6" rx="1.5"/>'
    b"</svg>"
    b"<h1>recoverage</h1>"
    b'<p class="muted">Access token required</p>'
    b"<p>This dashboard was started with <code>--token</code>."
    b" Open it with the token appended to the URL:</p>"
    b"<pre><code>?token=YOUR_TOKEN</code></pre>"
    b'<p class="muted small">The person who started the server has the token.'
    b" It is stored in a cookie afterwards, so you only need the URL once.</p>"
    b"</main></body></html>"
)


def _auth_token_matches(provided: str, auth_token: str | None = None) -> bool:
    # Constant-time comparison: a plain == leaks the token one byte at a
    # time to a client measuring response latency on a network-reachable
    # server (--allow-remote).  Both sides are encoded because
    # hmac.compare_digest raises TypeError on non-ASCII str — and *provided*
    # comes straight from request headers.  The encoding is not UTF-8 strict:
    # a credential decoded with surrogateescape (a harness, a filename, an
    # env value) carries U+DC80..U+DCFF, which UTF-8 cannot encode, so a
    # strict encode turns a wrong token into a 500 instead of a 401.
    # ``fs_text_bytes`` is the exact inverse of that decode, so it maps a
    # surrogate back to the byte it escaped and leaves valid text UTF-8.
    # ``auth_token`` pins the expected value to the snapshot the caller took;
    # without it the expected value is re-read, so a re-configure between
    # the caller's snapshot and this read could compare against the next
    # configuration's token.
    expected = _security_snapshot()[2] if auth_token is None else auth_token
    return bool(expected) and hmac.compare_digest(fs_text_bytes(provided), fs_text_bytes(expected))


#: Name of the HttpOnly cookie the ``?token=`` share-link flow sets, and the one
#: :func:`_require_auth` reads it back under.  ONE name, so the surface that
#: sets it and the gate that consumes it cannot drift apart.
AUTH_COOKIE_NAME = "recoverage_token"


def set_auth_cookie() -> None:
    """Set the auth cookie when this request carried ``?token=<token>``.

    The share link (``http://host:port/?token=TOKEN``) is the only way a
    browser hands the SPA a credential, and the cookie is what makes every
    later ``fetch``/``EventSource`` call and every relative link
    (``?target=...``, ``?idx=...``) authenticate without the query string
    riding along.  EVERY page surface that a share link can land on must set
    it: /potato renders only relative URLs, so a reader who arrived there with
    the token in the query lost it on the first click and got the 401 page
    back.

    No-op when no token is configured, when the request carries no ``?token=``,
    or when the value does not match; the 401 itself is :func:`_require_auth`'s
    job, which runs first.
    """
    _, _, auth_token, _ = _security_snapshot()
    if not auth_token or not _auth_token_matches(query_param("token"), auth_token):
        return
    # A header the peer will not accept must not break the page it rides on —
    # but it must not be invisible either.  A dropped Set-Cookie leaves the
    # reader authenticated for exactly one request and 401 on every link they
    # follow after it, which reads as a broken server and is diagnosable only
    # from this line.  The value is the server's own token, never the request's.
    #
    # Secure rides along only where the request arrived over TLS
    # (:func:`request_is_https`), because the cookie without it rides along
    # with every plaintext request to the same host: a reader who followed an
    # http:// link to a host that also answers https:// had their token handed
    # to whoever was on that connection.  The bundled listener speaks no TLS
    # and is reached over http on a loopback bind, where the flag would only
    # stop the cookie from ever being stored, so it is a property of the
    # request, not a fixed spelling.
    secure = "; Secure" if request_is_https() else ""
    try:
        response.set_header(
            "Set-Cookie",
            f"{AUTH_COOKIE_NAME}={auth_token}; Path=/; HttpOnly; SameSite=Strict{secure}",
        )
    except Exception:
        _log.warning(
            "Set-Cookie rejected for %s %s: the share link will 401 on every "
            "follow-on request (the page itself still renders)",
            _log_safe(request.method),
            _log_safe(request.path),
            exc_info=True,
            extra=request_log_fields(500),
        )


# ── Request instrumentation ─────────────────────────────────────────────────────────────
# One correlation id per request, carried on the log line, the response
# header, and the RED counters.  Without it a report of "the export was slow"
# can only be matched against a wall of undated, unlabelled lines, because
# the request log records neither the status nor how long anything took.

_REQUEST_ID_HEADER = "X-Request-ID"
_REQUEST_ID_MAX_LEN = 64
#: Per-thread so concurrent requests do not overwrite each other's id; the
#: serving threads are per-request, and a background thread (the SSE poller)
#: simply has none.
_REQUEST_TLS = threading.local()
#: The minted ids come from a per-process counter rather than OS entropy, so a
#: replay of the same request sequence produces the same ids and two runs can be
#: diffed line for line.  The id is a correlation label, not a credential:
#: nothing is authorized by it, and every value it can carry from outside comes
#: from the caller's own ``X-Request-ID`` header.
_REQUEST_ID_LOCK = threading.Lock()
_REQUEST_ID_SEQ = itertools.count(1)


def _mint_request_id() -> str:
    """A fresh correlation id: a zero-padded counter, 12 hex digits wide."""
    with _REQUEST_ID_LOCK:
        seq = next(_REQUEST_ID_SEQ)
    return f"{seq:012x}"


def _new_request_id() -> str:
    """Reuse the caller's correlation id, or mint one."""
    provided = _header(_REQUEST_ID_HEADER, "")
    if provided:
        # Untrusted: capped and control-char escaped so a crafted header
        # cannot forge log lines (same rule as _log_safe) or bloat the log.
        return truncate_text(_log_safe(provided), _REQUEST_ID_MAX_LEN)
    return _mint_request_id()


class _RequestIdFilter(logging.Filter):
    """Stamp the current request id onto every record the app logs.

    Records from other loggers (bottle, rebrew) never pass this filter, so
    the formatter supplies the same field's default for them.

    ``Logger.handle`` runs the filters of the logger a record was logged ON
    and never an ancestor's, so this reaches a module's lines only because
    every module logs on the one ``"recoverage"`` logger rather than on
    ``getLogger(__name__)``.  A module naming itself silently drops the
    correlation off every line it writes, which is what
    ``documents.py`` did; pinned by ``tests/test_metrics.py``
    (``TestRequestId``).
    """

    @override
    def filter(self, record: logging.LogRecord) -> bool:
        record.request_id = getattr(_REQUEST_TLS, "request_id", "-")
        return True


_log.addFilter(_RequestIdFilter())


@app.hook("before_request")
def _start_request() -> None:
    """Open the request's timing window and correlation id.

    Registered before the auth hook so a rejected request is still counted
    and still carries an id in its 401 line.  The id is left on the
    thread-local afterwards: the error handler runs after ``after_request``
    and its traceback line must carry the same id.
    """
    _REQUEST_TLS.request_id = _new_request_id()
    _REQUEST_TLS.started_at = clock.monotonic()
    metrics.REQUESTS.start()


@app.hook("after_request")
def _finish_request() -> None:
    """Record status and duration, and surface the id on the response.

    The counters answer "did it succeed, how long did it take"; a request
    past SLOW_REQUEST_MS is one line at WARNING instead of a number in a
    snapshot, because that is the only one an operator watching the log can
    act on.

    Durations here are wall-clock elapsed on the calling thread (via
    ``clock.monotonic``); they are a labeled per-request latency column in
    the health snapshot, not an instruction/work count, and a slow line
    means this request was slow end-to-end (including work handed to
    helpers and any preemption), never that the calling thread alone did
    that much CPU work.  ``timed`` below excludes only the unbounded
    routes (``metrics.UNBOUNDED_ROUTES``, the SSE stream); every other
    route's duration enters the windowed p50/p95.  An empty window reads
    p50/p95 as ``None`` in the snapshot (inconclusive, never a measured
    0 ms; see ``latency_window`` there).
    """
    request_id = getattr(_REQUEST_TLS, "request_id", None)
    started_at = getattr(_REQUEST_TLS, "started_at", None)
    _REQUEST_TLS.started_at = None
    _REQUEST_TLS.counted = None
    status = response.status_code
    # bottle raises from request.route when no route matched (a request
    # rejected in a before_request hook never reaches the router), so the
    # environ copy is the one that answers with None instead.
    matched = request.environ.get("bottle.route")
    rule = getattr(matched, "rule", None) if matched else None
    route = metrics.route_label(request.path, rule)
    if request_id:
        response.set_header(_REQUEST_ID_HEADER, request_id)
    if started_at is None:
        # before_request never ran (an error raised ahead of it, or a request
        # the WSGI harness issued without the hook): nothing to time. Say so:
        # a silent return filed no duration and no count, and a latency
        # verdict read off the window alone cannot tell "no request timed"
        # from "every request was fast". Per-request DEBUG, because the
        # harness-shaped case (a mounted app, a unit test driving the hook
        # directly) is the ordinary one and must not warn on every call.
        _log.debug(
            "Request %s %s -> %d untimed: no start stamp, deciding nothing",
            _log_safe(request.method),
            _log_safe(request.path),
            status,
        )
        metrics.REQUESTS.finish(
            route, status, float("nan"), timed=False, rule_matched=rule is not None
        )
        return
    # The subtraction is the verdict's first read and the count's last
    # chance to be filed: a broken clock shape (a patched ``monotonic``
    # returning text or an int past float range) raised here, BEFORE
    # ``REQUESTS.finish`` below could count the request at all, so the
    # request vanished from every counter and the latency window read the
    # requests around it as if it were fast.  ``metrics.finite_duration``
    # is the one refusal every counter already files under
    # ``invalid_durations`` and never as a 0 ms sample; the count must be
    # filed on ITS verdict, so the subtraction goes through the same guard
    # and a refused read still reaches ``finish`` (as ``nan``, which
    # ``finish`` refuses identically) instead of escaping the hook.  The
    # guard reads both operands: a start stamp a patched clock wrote can
    # be the broken one, not only the finish read.
    now = clock.monotonic()
    duration_ms: float = float("nan")
    if (
        isinstance(now, (int, float))
        and not isinstance(now, bool)
        and isinstance(started_at, (int, float))
        and not isinstance(started_at, bool)
    ):
        try:
            raw_ms = (float(now) - float(started_at)) * 1000.0
        except OverflowError:
            raw_ms = float("nan")
        if metrics.finite_duration(raw_ms) is not None:
            duration_ms = raw_ms
    timed = route not in metrics.UNBOUNDED_ROUTES
    metrics.REQUESTS.finish(route, status, duration_ms, timed=timed, rule_matched=rule is not None)
    _REQUEST_TLS.counted = (route, status)
    duration_ok = metrics.finite_duration(duration_ms) is not None
    if status >= 500:
        level, template = logging.ERROR, "%s %s -> %d in %s"
    elif timed and duration_ok and duration_ms >= metrics.SLOW_REQUEST_MS:
        level, template = logging.WARNING, "Slow request: %s %s -> %d in %s"
    # `_log_safe` is two `str.translate` calls over the control-character
    # table, and the arguments are evaluated before logging can discard them:
    # every request paid it whether or not DEBUG was enabled.  The guard is the
    # same check logging does internally, hoisted so the escaping is skipped
    # with it.
    elif _log.isEnabledFor(logging.DEBUG):
        level, template = logging.DEBUG, "%s %s -> %d in %s"
    else:
        return
    suffix = f"{duration_ms:.0f}ms" if duration_ok else "?ms"
    _log.log(
        level,
        template,
        _log_safe(request.method),
        _log_safe(request.path),
        status,
        # A broken clock read (non-finite/negative, already refused by
        # ``metrics.finish`` above) must not render as "nanms"/"infms" in
        # prose, nor as a measured "0ms" that reads as the fastest sample
        # in a latency verdict: it decides nothing, so the suffix above
        # reads "?ms".  The field omission in ``request_log_fields``
        # covers the structured half.
        suffix,
        extra=request_log_fields(status, duration_ms, route=route),
    )


def _reclassify_request(status: int) -> None:
    """Correct the counted status of a request that failed after the hook.

    ``after_request`` runs before bottle hands an escaped exception to the
    error handler, so it counted the request as the 200 it was still
    carrying.  Without this, every 500 and 503 (a corrupt or rebuilding
    unreadable coverage, the failure the operator most needs to see) would land in
    the 2xx bucket and the error rate would read zero.
    """
    counted = getattr(_REQUEST_TLS, "counted", None)
    if counted is not None:
        metrics.REQUESTS.reclassify(counted[0], counted[1], status)
        _REQUEST_TLS.counted = None


# Failed-token-attempt throttle: without it, a network-reachable server
# (--allow-remote + --token) accepts unlimited online guesses at the bearer
# token.  PER PEER, not one window for the process: a single global window
# handed two unrelated parties the same lever in both directions.  Ten failures
# from anyone locked EVERYONE out for the rest of the window, so an
# unauthenticated peer could deny the operator the dashboard indefinitely by
# never stopping, and any one successful request emptied the window, so the
# operator's own page loads handed a guesser on another host an unbounded supply
# of attempts.  Keyed on the socket peer, which a client cannot forge.
#
# A success clears its OWN peer's window and no other, so the operator who
# mistypes and retypes is forgiven without the guesser next to them being reset.
_AUTH_FAIL_WINDOW_SECONDS = 60.0
_AUTH_FAIL_MAX = 10
#: How many peers the map holds.  It is bounded because the key is a peer
#: address: a server accepting connections from a wide range cannot grow it
#: without limit, and each entry is a deque bounded by :data:`_AUTH_FAIL_MAX`
#: anyway.  Far above the number of machines on the LAN this is deployed on;
#: over it, a window whose failures have all aged out goes first, then the
#: oldest (see :func:`_evict_spent_peer_window`).
_AUTH_FAIL_MAX_PEERS = 1024
#: The throttle key for a request that carries no REMOTE_ADDR.  ONE bucket for
#: every such client, so an environ that never names a peer degrades to the one
#: shared window this used to be, rather than to no throttle at all (a fresh key
#: per request would hand every guesser a full window of its own).
_UNKNOWN_PEER = ""
_auth_failures: dict[str, deque[float]] = {}
_AUTH_FAILURES_LOCK = threading.Lock()


def _evict_spent_peer_window(now: float) -> None:
    """Make room for one more peer window, dropping a spent one if any exists.

    Caller holds :data:`_AUTH_FAILURES_LOCK`, and the map is already at
    :data:`_AUTH_FAIL_MAX_PEERS`.

    Evicting oldest-first regardless of the window's age throws away the
    throttle of a peer still inside it, and the address that arrives next
    resets a guesser that has already spent its ten attempts: an attacker with
    addresses to spare buys unlimited guesses out of a cap that reads as a
    limit on them.  Only a window whose NEWEST failure has aged out holds no
    state, so those go first, and the oldest still goes when every window is
    live, because the cap is a memory bound and keeping it costs one slow
    guess rather than an unbounded map.
    """
    for key, window in _auth_failures.items():
        # A window whose newest stamp is non-finite holds no live state
        # either (``now - nan >= window`` never holds) -- the same
        # expired reading :func:`_auth_throttle`'s prune gives it.
        if (
            not window
            or not math.isfinite(window[-1])
            or now - window[-1] >= _AUTH_FAIL_WINDOW_SECONDS
        ):
            del _auth_failures[key]
            return
    metrics.evict_oldest(_auth_failures, _AUTH_FAIL_MAX_PEERS)


def _auth_throttle_retry_after(peer: str, now: float) -> float:
    """Seconds until *peer*'s oldest live failure ages out (0.0 if not full).

    The 429's ``Retry-After`` must name this remainder, not the whole
    window: failures spread over the window expire one by one, so the
    first slot frees when the OLDEST ages out.  Advertising the full
    window on every refusal overstates the wait by up to a window.

    A broken clock read decides nothing here either: ``now`` at ``-inf``
    against a finite oldest failure makes the remainder ``+inf`` and the
    caller's ``math.ceil`` raises ``OverflowError`` out of the 429 it was
    spelling (a 500 for a throttled peer); ``now`` at ``-1e308`` spells a
    309-digit ``Retry-After``.  The remainder can never exceed the window
    the oldest failure lives in, so clamping to that window is the true
    remainder's ceiling for every finite read and the floor the broken
    one gets -- the same collapse ``api._retry_after_seconds`` gives the
    regen 429s.  A non-finite *oldest* stamp (a failure reserved under a
    NaN clock read) likewise names no remaining time: the whole window
    is the most it can still hold, never an unbounded wait.
    """
    with _AUTH_FAILURES_LOCK:
        window = _auth_failures.get(peer)
        if not window or len(window) < _AUTH_FAIL_MAX:
            return 0.0
        oldest = window[0]
        try:
            remaining = _AUTH_FAIL_WINDOW_SECONDS - (now - oldest)
        except OverflowError, TypeError, ValueError:
            return _AUTH_FAIL_WINDOW_SECONDS
        if not math.isfinite(remaining):
            return _AUTH_FAIL_WINDOW_SECONDS
        return min(_AUTH_FAIL_WINDOW_SECONDS, max(0.0, remaining))


def _auth_throttle(peer: str, now: float, reserve_slot: bool) -> bool:
    """Prune expired failures, enforce the window cap, optionally take a slot.

    The prune, the cap check, and *reserve_slot*'s append must share ONE
    critical section: as separate steps, a burst of concurrent bad-token
    requests from one peer all observe ``len < max`` before any of them records,
    and every one of them slips past the cap (check-then-act TOCTOU).  The slot
    is therefore taken BEFORE the token is verified; a verified request releases
    its peer's window again via :func:`_clear_auth_failures`.

    Returns True when that peer's window is full — the caller answers 429.
    """
    with _AUTH_FAILURES_LOCK:
        window = _auth_failures.get(peer)
        if window is None:
            window = deque()
            if len(_auth_failures) >= _AUTH_FAIL_MAX_PEERS:
                _evict_spent_peer_window(now)
            _auth_failures[peer] = window
        # ``>=``, matching the ``Retry-After`` the 429 advertises: at
        # exactly one window past the oldest failure that failure has
        # aged out, so a client retrying when told to is not refused
        # for a boundary the prune still held.
        #
        # A non-finite stamp cannot be aged: ``now - nan >= window`` is
        # False at every later ``now`` (real time included), so one
        # failure reserved under a NaN clock read pinned its peer at the
        # cap forever -- every later request, operator included, was
        # throttled with a ``Retry-After`` of 1s that never freed a slot.
        # A non-finite stamp therefore prunes as expired: it names no
        # instant inside the window, which is the same refusal
        # ``metrics.finite_duration`` gives a broken duration read.
        # A non-finite ``now`` against finite stamps prunes nothing
        # (``nan - t >= window`` and ``-inf - t >= window`` are both
        # False, ``+inf - t`` prunes only the finite stamps it genuinely
        # ages past), and the cap check below still throttles fail-closed.
        while window and (
            not math.isfinite(window[0]) or now - window[0] >= _AUTH_FAIL_WINDOW_SECONDS
        ):
            window.popleft()
        if not window and not reserve_slot:
            # The probe found the whole window aged out: it holds no state,
            # so drop the empty deque rather than leaving one spent entry
            # per peer seen in the map until the gauge or the cap eviction
            # sweeps it.  The same expiry both apply; a reserving request
            # keeps the (now empty) window it appends to.
            del _auth_failures[peer]
            return False
        if len(window) >= _AUTH_FAIL_MAX:
            return True
        if reserve_slot:
            window.append(now)
        return False


def auth_locked_peers() -> int:
    """How many peers are answering 429 right now, on the clock.

    A GAUGE, and the only reading of the throttle an operator can watch: the
    lifetime counters (:data:`metrics.AUTH`) say a guess happened, this says one
    is still in progress, which is the state a health probe should answer
    ``degraded`` for.  Expired windows are dropped first, on the same window and
    the same clock the gate enforces, so a lockout that ended between two probes
    does not keep the dashboard degraded for the rest of the process.
    """
    now = clock.monotonic()
    with _AUTH_FAILURES_LOCK:
        for key, window in list(_auth_failures.items()):
            # A non-finite newest stamp holds no live window (see
            # :func:`_auth_throttle`'s prune), so the gauge the health
            # probe reads does not stay degraded on a stamp no real
            # clock can age out.
            if (
                not window
                or not math.isfinite(window[-1])
                or now - window[-1] >= _AUTH_FAIL_WINDOW_SECONDS
            ):
                del _auth_failures[key]
        return sum(1 for window in _auth_failures.values() if len(window) >= _AUTH_FAIL_MAX)


def _clear_auth_failures(peer: str) -> None:
    """Forget *peer*'s failures, and only that peer's.

    Called on a verified request, so a mistyped-then-retyped token does not
    count twice against the person who owns the token.  It is keyed by peer
    precisely so it is not a reset button for anyone else: emptying the one
    shared window on every success is what let a guesser riding alongside the
    operator's own traffic guess without a bound.
    """
    with _AUTH_FAILURES_LOCK:
        _auth_failures.pop(peer, None)


#: The two headers a browser sends on a CORS preflight and on no other
#: request.  ``Origin`` names the page asking, ``Access-Control-Request-Method``
#: the verb it wants to use next; the actual request follows with its
#: credentials, this handshake carries none.
_PREFLIGHT_ORIGIN_HEADER = "Origin"
_PREFLIGHT_METHOD_HEADER = "Access-Control-Request-Method"


def _is_cors_preflight() -> bool:
    """Whether this request is a browser CORS preflight.

    Both headers are required, so a bare ``OPTIONS`` (which carries no
    ``Origin``) is not one and stays behind the token gate.  The preflight
    itself reaches no handler that reads coverage: it answers from
    :func:`_cors_preflight`, which returns an empty body for every path.
    """
    return request.method == "OPTIONS" and bool(
        _header(_PREFLIGHT_ORIGIN_HEADER, "") and _header(_PREFLIGHT_METHOD_HEADER, "")
    )


#: Paths a GET or HEAD reaches without the token: the two brand faces the 401
#: page draws in.  They are OFL fonts, byte-identical in every wheel and
#: credited in NOTICE, so fetching one tells an unauthenticated peer only that
#: recoverage is listening, which the 401 page already says.  Gating them left
#: the one page such a peer sees in a system face.  The favicon rides the
#: same argument for the browser error page: it is a committed brand asset
#: naming no project, target or document, and a locked-out reader's error
#: tab carrying the browser's default icon is the generic page this set
#: exists to prevent.  The share card rides the same argument: og-image.svg
#: is the committed mark-and-wordmark drawing the 401 page's og:image names,
#: and a crawler resolving that link without the token should still preview
#: this product rather than a login wall.  Nothing read from the
#: project, the coverage documents or the process is in this set, and a path
#: joins it only on that same argument (docs/THREAT_MODEL.md, flow 1).
_UNGATED_ASSETS = frozenset(
    {"/archivo.woff2", "/jetbrains-mono.woff2", "/favicon.svg", "/og-image.svg"}
)


def _require_auth() -> None:
    """Enforce the configured bearer token, or pass when none is set.

    Credentials, in order: ``Authorization: Bearer``, ``?token=``, the
    ``recoverage_token`` cookie.  A page request (Accept: text/html, non-/api
    path) gets the 401 HTML page; every other client gets the JSON 401
    contract, or the 429 once the fail window is full.

    A CORS preflight is exempt (:func:`_is_cors_preflight`): a browser sends
    no credential on it, so a token-gated server answered 401 to every
    preflight and the ``--cors`` + ``--token`` combination the API documents
    could never send a request at all.  Only the handshake is exempt; the
    request it precedes is authenticated by this same gate.

    The throttle window is the requesting peer's alone (see
    :func:`_auth_throttle`), so one client exhausting its guesses cannot
    answer 429 to the operator, and one operator's traffic cannot reset
    another client's count.
    """
    _, _, auth_token, _ = _security_snapshot()
    if (
        not auth_token
        or _is_cors_preflight()
        or (request.method in ("GET", "HEAD") and request.path in _UNGATED_ASSETS)
    ):
        return

    # The peer key for the throttle. REMOTE_ADDR is the socket peer here (the
    # same value the regen gate trusts), and the fallback keeps a harness that
    # omits it in one shared window rather than minting a fresh one per request.
    peer = request.environ.get("REMOTE_ADDR") or _UNKNOWN_PEER

    provided = _header("Authorization", "")
    if provided.startswith("Bearer "):
        provided = provided[len("Bearer ") :]
    else:
        provided = query_param("token")
        if not provided:
            provided = request.get_cookie(AUTH_COOKIE_NAME, default="")
    if _auth_token_matches(provided, auth_token):
        _clear_auth_failures(peer)
        return

    now = clock.monotonic()
    if _auth_throttle(peer, now, reserve_slot=True):
        # Counted separately from a failed attempt: one is a typo answered
        # 401, the other is a peer the gate has stopped reading.  Nothing else
        # counts the 429 arm, because the per-request line is DEBUG below the
        # slow-request threshold, so without this the attempts past a full
        # window left no trace at all.
        metrics.AUTH.note_throttled()
        logged_peer = peer_label()
        _log.warning(
            "Auth throttle: refusing request from %s (429)",
            logged_peer,
            extra=request_log_fields(429, peer=logged_peer),
        )
        # `retry_after` in the body as well as the header: the two 429s the
        # regen route sends and the 503 the SSE cap sends both put the wait in
        # the envelope, so a client reading the documented JSON contract gets
        # the same field whichever limit it hit.  One value in both places.
        # Ceiled, never truncated, like ``api._retry_after_seconds``: the
        # window is a float, so ``int()`` would tell a client to retry inside
        # a fractional remainder the gate still holds, and ``max(1, ...)``
        # keeps a sub-second remainder from reading as no wait at all.
        # The remainder is time to the OLDEST failure aging out (the first
        # slot that frees), not the whole window: advertising the full
        # window made the header the verdict clients timed against,
        # overstating the gate's own wait whenever failures were spread.
        retry_after = max(1, math.ceil(_auth_throttle_retry_after(peer, now)))
        raise json_err(
            429,
            {
                "error": "rate limited",
                "detail": "too many failed token attempts; retry later",
                "retry_after": retry_after,
            },
            Retry_After=str(retry_after),
        )

    # Audit trail for brute-force visibility: on a network-reachable server
    # (--allow-remote --token) the throttle bounds guessing, but a silent 401
    # gives the operator no way to see the attempt happened.  The provided
    # value is never logged (it may be someone's near-miss guess at a
    # secret); REMOTE_ADDR comes from the socket peer and is escaped, because
    # behind a proxy that folds a header into it, it is as hostile as any
    # other untrusted value and a %0A in it would forge the line below.
    metrics.AUTH.note_failure()
    logged_peer = peer_label()
    _log.warning(
        "Rejected %s auth token from %s",
        "missing" if not provided else "invalid",
        logged_peer,
        extra=request_log_fields(401, peer=logged_peer),
    )
    # A browser asking for a page gets a page; API clients keep the JSON
    # error contract.  Someone handed a share URL who dropped the query
    # string used to land on a raw JSON blob with no way to tell what to do.
    wants_html = "text/html" in _header("Accept", "") and not request.path.startswith("/api/")
    if wants_html:
        # Compressed like _html_error's pages (the same ~2 KB shape): raised
        # raw, this was the second HTML response that ignored
        # Accept-Encoding, and with no Vary a shared cache could hand the
        # identity body to a client that asked for br.
        body401, encoding401 = compress_payload(_UNAUTHORIZED_HTML, _header("Accept-Encoding", ""))
        headers401 = {"Cache-Control": "no-store", "Vary": "Accept-Encoding"}
        if encoding401:
            headers401["Content-Encoding"] = encoding401
        raise HTTPResponse(
            status=401,
            body=body401,
            content_type="text/html; charset=utf-8",
            # The JSON error contract already sets no-store (json_err); this
            # page is the one 401 that did not, so a shared cache could store
            # and replay a pre-auth body.
            headers=headers401,
        )
    raise json_err(
        401,
        {"error": "unauthorized", "detail": "missing or invalid token"},
    )


app.add_hook("before_request", _require_auth)


def _reject_broken_project_config() -> None:
    """Refuse a request when the project file is present but unreadable.

    Registered after the auth hook, so a missing token still answers 401.
    ``coverage_source`` raises ``WorkspaceConfigError`` for a present file that is
    not UTF-8 TOML; serving anyway would read ``db/``, which may be a
    different project's coverage than the one the file named. ``RECOVERAGE_SNAPSHOTS``
    is applied first, so an explicit portable snapshot directory still serves.
    """
    try:
        coverage_source()
    except WorkspaceNotFound:
        return
    except WorkspaceConfigError as exc:
        _log.warning(
            "recoverage: %s",
            _log_safe(str(exc)),
            extra=request_log_fields(503),
        )
        # "error" is the human message and every other 503 spells it the same
        # way; the machine-readable key is carried by the status mapping.
        raise json_err(
            503,
            {
                "error": "Database unavailable",
                "detail": f"{CONFIG_NAME} cannot be read; fix the file or set RECOVERAGE_SNAPSHOTS",
            },
        ) from None


app.add_hook("before_request", _reject_broken_project_config)


_db_unavailable_lock = threading.Lock()
_db_unavailable_open = False


def _log_db_unavailable(
    exc: Exception, *, method: str, path: str, route: str | None = None
) -> None:
    """Log a coverage-unreadable 503 on transition only, never per request.

    A broken document makes every snapshot read fail with the same cause, so
    logging at WARNING on every request floods the log for as long as it
    stays broken -- the same per-probe flood ``api._log_health_status``
    exists to stop for /api/health, and the same degraded-not-failed shape
    as ``api._log_targets_fallback``.  The first failure of an outage logs at
    WARNING; repeats are DEBUG (still correlatable by request id); the first
    success after the outage logs one INFO recovery line.  ``_note_db_readable``
    clears the outage from the success paths.
    """
    global _db_unavailable_open
    with _db_unavailable_lock:
        was_open = _db_unavailable_open
        if not was_open:
            _db_unavailable_open = True
    extra = request_log_fields(503, route=route) if route is not None else request_log_fields(503)
    if was_open:
        _log.debug(
            "Coverage unavailable serving %s %s (outage already logged): %s: %s",
            _log_safe(method),
            _log_safe(path),
            type(exc).__name__,
            _log_safe(str(exc)),
            extra=extra,
        )
    else:
        _log.warning(
            "Coverage unavailable serving %s %s: %s: %s",
            _log_safe(method),
            _log_safe(path),
            type(exc).__name__,
            _log_safe(str(exc)),
            extra=extra,
        )


def _note_db_readable() -> None:
    """Close a logged coverage outage; one INFO line on the transition out."""
    global _db_unavailable_open
    with _db_unavailable_lock:
        was_open = _db_unavailable_open
        _db_unavailable_open = False
    if was_open:
        _log.info(
            "Coverage readable again",
            extra={LOG_FIELDS_ATTR: {"event": "db_unavailable_recovered", "status": 503}},
        )


def db_unavailable_err(exc: Exception) -> HTTPResponse:
    """JSON 503 for unreadable coverage, logged so the failure is visible.

    ONE tail for every coverage-read failure path (the shared target snapshot
    and the unexpected-error handler): without the log line a missing or
    malformed document is invisible in the server log — the 503 only reaches
    the one client that happened to make the request.  The log line carries the
    full cause and the absolute path; the body carries the exception class and
    the rebuild hint and nothing else, because every read endpoint is
    unauthenticated unless the operator passed --token, and --allow-remote puts
    it on a network.  Potato Mode's 503 page carries the same hint.
    """
    _log_db_unavailable(exc, method=request.method, path=request.path)
    return json_err(
        503,
        {
            "error": "Database unavailable",
            "detail": f"{type(exc).__name__}: inspect project inputs or explicit snapshots; "
            "the server log names the cause",
        },
    )


@app.error(500)
def _handle_unexpected_error(error: Any) -> Any:
    """Keep every surface's error contract when a handler raises unexpectedly.

    Snapshot loading already returns 503 JSON, but a document that turns out to
    be unreadable while a handler walks it (a file replaced between the stat and
    the read) raised inside the handler and surfaced as Bottle's HTML 500.
    Every :class:`CoverageTomlError` becomes a 503 JSON response instead.

    Non-coverage exceptions are logged here with their request context: bottle
    only dumps the raw traceback to wsgi.errors (and ``serve`` runs wsgiref with
    quiet=True), so without this the failing endpoint is hard to identify from
    the log alone.  /api/* requests get the standard JSON 500 contract — the
    SPA's fetch() handlers and API consumers parse JSON, not Bottle's HTML
    error page — while UI routes keep Bottle's HTML error page.
    """
    exc = getattr(error, "exception", None)
    if isinstance(exc, (CoverageTomlError, WorkspaceNotFound)):
        _reclassify_request(503)
        return db_unavailable_err(exc)
    # Returning the HTTPError itself would make _cast re-enter the error
    # handler (recursion until the wsgi catch-all); returning None would emit
    # an empty 500 body.  Method/path are attacker-controlled and this fires
    # on arbitrary unhandled exceptions, so they get the same control-char
    # escaping as every other request log (%0A in the path would otherwise
    # forge multi-line entries exactly when the operator reads the traceback).
    _reclassify_request(500)
    _log.error(
        "Unhandled error serving %s %s",
        _log_safe(request.method),
        _log_safe(request.path),
        exc_info=exc or error,
        extra=request_log_fields(500),
    )
    if request.path.startswith("/api/"):
        return json_err(
            500,
            {
                "error": "Internal server error",
                "detail": "the server log names the cause",
            },
        )
    # A browser path gets the accessible page, not Bottle's default, which
    # names no language and carries no <main> (server.html_error).  The
    # detail stays generic here: the traceback text is log material, and a
    # browser page carrying it would leak internals the JSON arm withholds.
    return html_error(500, "the server log names the cause")


@app.hook("before_request")
def _log_request() -> None:
    """Reject requests carrying a Host this bind does not answer for.

    (The method/path line for every request, with its status and duration,
    is emitted once by the after_request hook.)
    """
    allowed = allowed_hosts()
    if allowed is not None:
        # DNS-rebinding guard for loopback installs: the Host header must name
        # a loopback host.  Requests without a Host header (non-HTTP/1.1
        # clients, WSGI test harnesses) are left to the server's own address
        # handling.
        host = _header("Host", "")
        if host and _hostname_of(host) not in allowed:
            # Audit trail: a rejected Host on a loopback bind is a
            # DNS-rebinding attempt signal; without it the 400 leaves no
            # trace for incident investigation.  %r escapes control
            # characters, so the hostile value cannot forge log lines.
            logged_peer = peer_label()
            _log.warning(
                "Rejected request with unexpected Host header %r from %s",
                host,
                logged_peer,
                extra=request_log_fields(
                    400,
                    host=_log_safe(host),
                    peer=logged_peer,
                ),
            )
            raise json_err(
                400,
                {
                    "error": "Bad Request",
                    "detail": f"unexpected Host header {host!r}",
                },
            )


# Content-Security-Policy for the dashboard.  The SPA inlines its built bundle
# into the HTML shell, so ``script-src`` names that bundle by its CSP hash
# rather than ``'unsafe-inline'``: an injected inline script then does not
# run, which is the difference between a markup slip anywhere rendering
# source-derived text and one executing with the dashboard's authority (it
# can read every ``/api/*`` response, and the auth cookie rides along).
# The hash is registered by ``recoverage.ui`` (the one module that inlines
# the bundle; ``server`` sits below it and cannot import it) through
# :func:`register_script_hash`, keyed on the exact bytes spliced into the
# shell, and is a function of those bytes alone, so a rebuilt bundle moves
# it with the bundle.  Until the first shell build registers one -- a
# mounted app that has not served ``/`` yet -- the policy names no inline
# script at all: fail closed, and the first ``/`` response carries the hash
# its own handler just registered (the ``after_request`` hook runs after
# the handler).  Inline STYLES remain, because the shell inlines its
# stylesheet and the SPA sets styles from code; everything else is
# same-origin (the bundle and the assets, fetch/EventSource to ``/api/*``)
# or ``data:`` images (grid sprites, SVG badges).  The policy still pins the
# useful gates: no plugins, no base-element hijack, no framing, no off-host
# exfil from any future injection sink.
_CSP = (
    "default-src 'self'; "
    "script-src 'self' {script_hash}; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "font-src 'self'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)

#: The two route prefixes whose responses are files out of the PROJECT tree
#: rather than the dashboard's own documents (see ``recoverage.ui.serve_repo_file``).
_REPO_FILE_PREFIXES: tuple[str, ...] = ("/src/", "/original/", "/files/")

#: Policy for a served project file.  It exists because those files carry a
#: content type guessed from their own suffix, so an ``.html`` or an ``.svg``
#: anywhere under ``src/`` or ``original/`` is rendered AS a document by the
#: browser, at this origin, under the policy above — and that policy allows
#: inline script.  A file the project tree picked up (a vendored page, a
#: generated report) would then run with the dashboard's own authority: it can
#: read every ``/api/*`` response, and when ``--token`` is on, the auth cookie
#: rides along on those requests even though the script cannot read it.
#:
#: ``sandbox`` puts the document in an opaque origin with scripting, forms and
#: plugins off, and ``default-src 'none'`` denies everything it could still ask
#: for.  The files stay readable — the code panes fetch them, and a reader who
#: opens one sees the text, which is what a source file under a coverage
#: dashboard is for.
_INERT_CSP = "default-src 'none'; sandbox; base-uri 'none'; form-action 'none'"


#: The CSP ``'sha256-…'`` sources for the shell's inline scripts, registered
#: by the module that builds the shell (``recoverage.ui``).  ``""`` until the
#: first shell build: the policy then names no inline script (fail closed,
#: see ``_CSP``).
_SCRIPT_HASH = ""


def register_script_hash(scripts: str | Collection[bytes | str]) -> None:
    """Register the CSP hashes of the exact inline-script texts in the shell.

    Each *scripts* entry is one ``<script>`` element's text content -- the
    hand-written boot/theme shells in the template and the inlined bundle,
    each after ``ui``'s breakout escape -- because the hash must name the
    bytes the browser hashes, not the asset files'.  Bytes entries are
    hashed as served (the shell's own bytes); string entries encode as
    UTF-8, which is what an already-UTF-8 shell's scripts hash to either
    way.  A re-register of the same texts is a no-op in effect (the
    digests are a function of them), so concurrent shell builds cannot
    leave the policy naming a script that is not the one being served.
    Registration REPLACES the set: a rebuild that dropped a shell script
    must drop its hash with it, or the policy would keep trusting a
    script the shell no longer holds.  Callers register only a payload
    they publish as the served shell (``ui`` registers at its
    publication sites, not at build time), so a built-but-discarded
    payload -- a loser of a generation race, a shell built over a
    patched asset directory and never filed -- cannot replace the hashes
    of the shell actually being served and leave it scriptless.
    """
    global _SCRIPT_HASH
    texts = (scripts,) if isinstance(scripts, (str, bytes)) else scripts
    _SCRIPT_HASH = " ".join(
        "'sha256-"
        + base64.b64encode(
            hashlib.sha256(text if isinstance(text, bytes) else text.encode("utf-8")).digest()
        ).decode("ascii")
        + "'"
        for text in texts
    )


def dashboard_csp() -> str:
    """The dashboard policy with the registered bundle hash substituted.

    Built per call from the one ``_CSP`` template (a string build the
    ``after_request`` hook already exceeds with its header writes), so the
    hash can never be a second, divergent copy of the policy.
    """
    return _CSP.replace("{script_hash}", _SCRIPT_HASH).replace("  ", " ").strip()


def csp_for_path(path: str) -> str:
    """The Content-Security-Policy *path* is answered under.

    ONE place, so the hook cannot answer a project file with the dashboard's own
    policy while the constant beside it says otherwise.
    """
    if path.startswith(_REPO_FILE_PREFIXES):
        return _INERT_CSP
    return dashboard_csp()


def _merge_vary(origin: str) -> None:
    """Add "Origin" to the response's Vary without dropping what is there.

    Compressed responses already carry "Accept-Encoding"; a shared cache must
    key on both, so the token is appended rather than replacing the header.
    """
    existing = [v.strip() for v in response.headers.get("Vary", "").split(",") if v.strip()]
    if origin not in existing:
        existing.append(origin)
    response.set_header("Vary", ", ".join(existing))


@app.hook("after_request")
def _security_headers() -> None:
    response.set_header("X-Content-Type-Options", "nosniff")
    response.set_header("X-Frame-Options", "DENY")
    response.set_header("Content-Security-Policy", csp_for_path(request.path))
    # The dashboard uses no powerful browser features: no camera, mic,
    # geolocation, payment, USB/serial, fullscreen or workers.  An empty
    # allowlist denies every feature not named, so a future script that
    # reaches for one fails closed instead of silently succeeding.
    # clipboard-write is not listed: the copy buttons need it and the
    # browser already gates it behind a user gesture.
    response.set_header(
        "Permissions-Policy",
        "camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), "
        "fullscreen=(), web-share=(), xr-spatial-tracking=()",
    )
    # Cross-origin isolation headers: COOP severs the browsing context from
    # any opener, and CORP keeps the dashboard's own assets from being
    # embedded elsewhere. They do not break the SPA: no popups, no
    # cross-origin embeds.
    response.set_header("Cross-Origin-Opener-Policy", "same-origin")
    response.set_header("Cross-Origin-Resource-Policy", "same-origin")
    # Tokens travel in URLs (?token= share links); never let them leak to a
    # third party via Referer if the dashboard ever navigates off-host.
    response.set_header("Referrer-Policy", "no-referrer")
    if request_is_https():
        # Only where the request arrived over TLS: an HSTS header delivered
        # over http is discarded by every browser, so sending it
        # unconditionally buys nothing, and a browser that honours it is
        # asserting a fact about the connection this response came in on.
        response.set_header("Strict-Transport-Security", f"max-age={HSTS_MAX_AGE_SECONDS}")
    origin = _header("Origin", "")
    cors_on, cors_origins, _, _ = _security_snapshot()
    # Echo the NORMALIZED origin, never the raw header: a request Origin
    # carrying a path/query/fragment or a case variant normalizes onto the
    # allowlist entry, and reflecting it verbatim would put a value the
    # allowlist never stored into a credentialed CORS response header.
    normalized_origin = normalize_origin(origin) if origin else ""
    if cors_on and normalized_origin and normalized_origin in cors_origins:
        response.set_header("Access-Control-Allow-Origin", normalized_origin)
        _merge_vary("Origin")
        response.set_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        # The credential/validator/correlation headers the API itself
        # documents.  Without Authorization in this list a --cors frontend
        # cannot use the --token auth the README advertises (the preflight
        # fails, so the request is never sent), without If-None-Match it
        # cannot do the conditional GET that every ETag-bearing endpoint
        # (/data, /asm, /bytes, /potato) is built around, without
        # Idempotency-Key the retry POST /api/regen documents never reaches
        # the handler that reads it, and without X-Request-ID the correlation
        # id a client is told to send ("Send your own X-Request-ID and the
        # server uses it instead of minting one, so a report from a client can
        # be matched to the server log") cannot leave the browser at all: the
        # preflight refuses the request before the header is ever sent.
        response.set_header(
            "Access-Control-Allow-Headers",
            "Content-Type, Authorization, If-None-Match, Idempotency-Key, X-Request-ID",
        )
        # ETag and Retry-After are response headers a cross-origin client
        # cannot read unless they are exposed; without this the validator the
        # server sends is invisible to the client that needs it, and so is the
        # `Idempotent-Replay: true` that is the whole answer to a replayed
        # Idempotency-Key.  X-Request-ID is the same case from the other side:
        # it is on EVERY response and is what joins a client's report to the
        # server log, so a cross-origin client that cannot read it can report
        # "the map failed" with nothing for the operator to grep.  It is a
        # correlation label, not a credential (see _REQUEST_ID_HEADER), so
        # exposing it grants nothing.
        response.set_header(
            "Access-Control-Expose-Headers",
            "ETag, Retry-After, Idempotent-Replay, X-Request-ID",
        )
        response.set_header("Access-Control-Allow-Credentials", "true")
    elif origin:
        # Ensure caches key on Origin even when not allowed.
        _merge_vary("Origin")


@app.route("<path:path>", method="OPTIONS")
def _cors_preflight(path: str) -> str:
    """Handle CORS preflight requests. Headers are set by the after_request hook."""
    return ""


# Private aliases for the promoted cross-module helpers above: the public
# spellings are the in-tree surface api/potato/ui/cli/ops/disasm import;
# these keep existing tests and internal references resolving.
_normalize_origin = normalize_origin
_snapshot_db_mtime = snapshot_db_mtime
_etag_or_304 = etag_or_304
_bucket_row = bucket_row
_painted_bucket_row = painted_bucket_row
_section_summary = section_summary
_section_stats = section_stats
_cell_json = cell_json
_html_error = html_error
_evict_oldest = metrics.evict_oldest
_STORAGE_KIND_LABELS = STORAGE_KIND_LABELS
