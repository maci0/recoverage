"""recoverage — coverage dashboard for binary-matching decompilation projects.

Module map (dependencies point one way, left to right):

- ``clock``       — the one time source the request path reads (no in-package
  deps)
- ``metrics``     — in-process RED + connection + regen counters (no in-package
  deps)
- ``logging_setup`` — the one log shape every process writes: layout, stamp
  filter, structured formatter, quiet-once-spent stderr handler (imports
  clock+metrics; ``cli`` re-exports its names and ``ops`` reads it directly,
  so neither transport reaches up into the other for log rendering)
- ``status_colors`` — shared terminal status palette (no in-package deps)
- ``config``      — RECOVERAGE_* parsing, validation, startup banner; also the
  one ASCII-integer parse (``parse_ascii_int``/``strip_sign``) every
  request-supplied number reads — ``int()``'s Unicode digits and ``_``
  separator would otherwise name a value no surface documents (no in-package
  deps)
- ``logfmt``      — log line layout, the clock stamp filter and the structured
  formatter the CLI and the ops worker both render through (imports
  ``clock``+``metrics``; lazy)
- ``devserver``   — the WSGI serving stack: socket family, admission cap, socket
  deadline, keep-alive framing (imports config+metrics; stdlib only)
- ``_paths``      — live project or explicit portable snapshot resolution (imports config)
- ``documents``   — immutable live views or portable documents read per file;
  portable TOML parses persist across restarts
- ``backup``      — verified backup/restore of explicitly selected portable exports
- ``regen``       — explicit refresh of Rebrew's shared live project view
  (cross-process regen lock; no in-package deps)
- ``server``      — Bottle app, hooks/auth, shared helpers (snapshot access,
  compression, stats, DLL cache, the ``is_plain_relative`` path-containment
  rule every route and the C-source reader share); defines ``app`` plus its
  cross-cutting wiring (auth/log/security-header hooks, 500 handler,
  OPTIONS preflight catch-all) but no content routes; configured at
  startup via ``configure_security()``
- ``reporting``   — the report's rows, escaping, exports, gate verdict and the
  floored percentage helpers (``coverage_pct``/``pct_1dp``) every surface
  prints, shared by the CLI and the ops so every surface prints the same
  numbers (no in-package deps; a leaf the route modules read directly, never
  through ``server``)
- ``logfmt``      — the one stderr log rendering (``LOG_FORMAT``,
  ``StructuredFormatter``, ``ClockStampedFilter``, ``StderrHandler``) shared
  by the CLI and the ops worker (imports clock+metrics; ``cli`` re-exports
  its names)
- ``potato``      — server-side HTML renderer (imports server+disasm+_paths)
- ``ui``          — SPA/static routes (imports server; /potato is mounted by
  potato)
- ``disasm``      — Capstone disassembly: availability probe, thread-local Cs,
  per-slice memo (imports server; a capability module, so it imports no route)
- ``api``         — /api/* routes (imports server+regen+disasm+_paths+clock+metrics)
- ``webapp``      — composition root: imports api+ui+potato so ``app`` has
  every route; import this when you need a fully wired app
- ``cli``         — Typer entry point (serves ``webapp.app``; imports
  server+regen for config and stats helpers, reports through ``reporting``,
  and mounts ``ops``'s Typer group at the end, the one cli→ops edge)
- ``ops``         — the ``recoverage.*`` ops the backend dispatches: one JSON
  request on stdin, one reply on stdout (imports reporting+_paths+logfmt;
  reaches documents and server lazily inside operation bodies)
- ``clispec``     — clispec 0.3 document for the CLI (imports reporting)
- ``__main__``    — ``python -m recoverage``; forwards argv to ``cli.main``

Route modules register on import; there are no cycles.
``tests/test_import_graph.py`` enforces the level order above, the acyclicity,
and that every module here is named in this map, so a new module has to
declare where it sits.

Public library surface
----------------------
``recoverage.RecoError`` (and its subclasses, listed in ``__all__``), the
``configure_security`` startup policy (with its ``allowed_hosts``/
``cors_enabled``/``cors_allowed_origins`` readers) and ``configure_startup``/
``startup_config`` (the startup settings ``/api/health`` reports), and
``recoverage.app`` — the fully wired WSGI application to mount — are the
names a library consumer reaches for first.  Every name is imported lazily
so ``recoverage`` itself stays importable without its heavy dependencies
(Bottle, Rebrew).
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from recoverage.backup import BackupError
    from recoverage.config import ConfigError, RecoError
    from recoverage.disasm import CapstoneUnavailableError
    from recoverage.ops import (
        ConflictError,
        InvalidRequestError,
        NotFoundError,
        OpsError,
        SourceRefusedError,
    )
    from recoverage.regen import RegenBusyError, RegenError
    from recoverage.server import (
        LOOPBACK_HOSTS,
        CoverageDocumentError,
        RequestBodyError,
        RequestBodyMalformedError,
        RequestBodyTooLargeError,
        allowed_hosts,
        configure_security,
        configure_startup,
        cors_allowed_origins,
        cors_enabled,
        startup_config,
    )
    from recoverage.ui import MissingAssetError
    from recoverage.webapp import app


def __dir__() -> list[str]:
    """Names the package exposes, including the lazy ones.

    Without this, ``dir(recoverage)`` omits ``RecoError`` and ``app`` (they
    are not in the module ``__dict__``), so tab-completion and
    ``help(recoverage)`` do not surface the public library API.
    """
    return sorted({*globals(), *__all__})


_LAZY_ORIGINS: dict[str, str] = {
    "RecoError": "recoverage.config",
    "ConfigError": "recoverage.config",
    "BackupError": "recoverage.backup",
    "CapstoneUnavailableError": "recoverage.disasm",
    "MissingAssetError": "recoverage.ui",
    "ConflictError": "recoverage.ops",
    "InvalidRequestError": "recoverage.ops",
    "NotFoundError": "recoverage.ops",
    "OpsError": "recoverage.ops",
    "SourceRefusedError": "recoverage.ops",
    "RegenBusyError": "recoverage.regen",
    "RegenError": "recoverage.regen",
    "RequestBodyError": "recoverage.server",
    "RequestBodyMalformedError": "recoverage.server",
    "RequestBodyTooLargeError": "recoverage.server",
    "CoverageDocumentError": "recoverage.server",
    "LOOPBACK_HOSTS": "recoverage.server",
    "allowed_hosts": "recoverage.server",
    "configure_security": "recoverage.server",
    "configure_startup": "recoverage.server",
    "cors_allowed_origins": "recoverage.server",
    "cors_enabled": "recoverage.server",
    "startup_config": "recoverage.server",
    "app": "recoverage.webapp",
}


def __getattr__(name: str) -> object:
    """Lazy attribute access for the public library surface.

    ``RecoError``/``ConfigError`` come from :mod:`recoverage.config`, the
    thirteen remaining error subclasses (``BackupError``, ``CapstoneUnavailableError``,
    ``MissingAssetError``, ``ConflictError``, ``InvalidRequestError``, ``NotFoundError``,
    ``OpsError``, ``SourceRefusedError``, ``RegenBusyError``, ``RegenError``,
    ``RequestBodyError``, ``RequestBodyMalformedError`` and
    ``RequestBodyTooLargeError``) from their own modules, ``app`` from
    :mod:`recoverage.webapp` (the composition root that mounts every route),
    and ``configure_security``/``configure_startup``/``LOOPBACK_HOSTS``/
    ``cors_enabled``/``cors_allowed_origins``/``allowed_hosts``/
    ``startup_config`` from :mod:`recoverage.server`;
    each is imported only on first access so importing ``recoverage`` does
    not pay for Bottle or Rebrew.

    A resolved name is cached in the module ``__dict__``: without it every
    ``recoverage.RecoError`` access re-entered this getter and re-ran the
    ``sys.modules`` lookup for its target module (a one-off ~0.43 µs per
    access against ~0.05 µs for a dict hit on the development machine; no
    gate reads that figure), and ``dir()`` above already
    promises these names as ordinary module members.
    """
    module_name = _LAZY_ORIGINS.get(name)
    if module_name is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    from importlib import import_module

    resolved: object = getattr(import_module(module_name), name)
    # One dict operation publishes the name, so two threads racing a
    # first access converge on the first published object instead of
    # each returning its own import result while the last store wins
    # in the module dict.
    published: object = globals().setdefault(name, resolved)
    return published


__version__ = "11.3.0"

__all__ = [
    "LOOPBACK_HOSTS",
    "BackupError",
    "CapstoneUnavailableError",
    "ConfigError",
    "ConflictError",
    "CoverageDocumentError",
    "InvalidRequestError",
    "MissingAssetError",
    "NotFoundError",
    "OpsError",
    "RecoError",
    "RegenBusyError",
    "RegenError",
    "RequestBodyError",
    "RequestBodyMalformedError",
    "RequestBodyTooLargeError",
    "SourceRefusedError",
    "__version__",
    "allowed_hosts",
    "app",
    "configure_security",
    "configure_startup",
    "cors_allowed_origins",
    "cors_enabled",
    "startup_config",
]
