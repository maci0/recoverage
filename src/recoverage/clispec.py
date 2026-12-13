"""clispec 0.3 document for the recoverage CLI. No config, credentials, or network."""

from __future__ import annotations

lazy from typing import Any, cast

lazy from recoverage import __version__
lazy from recoverage.reporting import copy_json_value

__all__ = [
    "build_schema",
]

_RETRY = (
    " No idempotency key is accepted, so a retry is not a safe substitute for"
    " knowing whether the first run finished."
)

_IDEMPOTENT_NOTE = (
    " A repeat run converges: a retry (stamped name, identical bytes, or an"
    " already-restored destination) is verified against what the first run"
    " left rather than rewriting it."
)

_REGEN_NOTE = (
    " A repeat run refreshes the same live view again; it writes no coverage"
    " files, so running it twice leaves the project as running it once did."
)

_ITEMS = [
    {"name": "items", "type": "array", "items": {"type": "object"}},
    {"name": "total", "type": "integer"},
]


def _copy_items() -> list[dict[str, Any]]:
    # Fresh containers per call via ``reporting.copy_json_value``, not a
    # deepcopy (see that function's docstring).  Copy every key present
    # rather than naming the current ones: a key added to ``_ITEMS`` and
    # omitted here would be silently dropped from every bounded command's
    # schema while this copy still read as tested.
    return cast("list[dict[str, Any]]", copy_json_value(_ITEMS))


def _command(
    name: str,
    description: str,
    effects: str,
    *,
    collection: bool = False,
    effect_note: str = "",
) -> dict[str, Any]:
    text = description
    if effects == "non_idempotent":
        text += _RETRY
    elif effects == "idempotent":
        # The backup-shaped note names stamped archives and restored
        # destinations, which `regen` (a lock file and a fresh read) does
        # not have; it passes its own note instead of inheriting a
        # description of another command's retry.
        text += effect_note or _IDEMPOTENT_NOTE
    spec: dict[str, Any] = {
        "name": name,
        "description": text,
        "effects": effects,
        "output_kind": "data",
    }
    if collection:
        spec["cardinality"] = "bounded"
        # A fresh copy per command, not the shared list: ``_COMMANDS`` is
        # built once at import and ``build_schema`` copies it, but a copy
        # that preserved intra-graph aliasing would share this one list
        # across collection commands in a returned document, and a caller
        # mutating one command's fields would rewrite its siblings.
        spec["output_fields"] = _copy_items()
    else:
        spec["cardinality"] = "single"
        spec["stdout_schema"] = {}
    return spec


# Invocable commands only. `recoverage` with no command is `serve`.
_COMMANDS: tuple[dict[str, Any], ...] = (
    _command(
        "serve",
        "Start the coverage dashboard and serve it until the process is stopped."
        " It takes no --json flag; a global -o json turns its refusals (bind"
        " gate, port taken) into the stderr error envelope.",
        "non_idempotent",
    ),
    _command(
        "stats",
        "Print coverage stats for each target.",
        "read_only",
        collection=True,
    ),
    _command(
        "export",
        "Export coverage rows. JSON is the items envelope; csv and md are text artifacts.",
        "read_only",
        collection=True,
    ),
    _command(
        "check",
        "Compare coverage with a threshold. Exit 1 prints the verdict document"
        " on stdout and is the same code for a threshold miss and for"
        " nothing compared. Exit 2 is a bad threshold or an unreadable"
        " coverage document.",
        "read_only",
    ),
    _command(
        "ops call",
        "Answer one dispatched op: the JSON request on stdin, the reply on stdout."
        " A refused request prints its error document on stdout and exits 2"
        " (the backend wire contract; read the document's code/status, not"
        " the exit code alone). A startup refusal before any reply (a bad"
        " workspace) prints prose to stderr, or the cli error envelope under"
        " a global -o json/--json; stdout stays the reply channel alone.",
        "read_only",
    ),
    _command(
        "ops serve",
        "Serve the dispatched ops over HTTP: POST /<op> with a bearer token."
        " A refused startup exits 2 (the backend wire contract), as does a"
        " bad RECOVERAGE_LOG_LEVEL; a global -o json turns that refusal into"
        " the stderr error envelope.",
        "read_only",
    ),
    _command(
        "regen",
        "Refresh the live project view; the only file written is the regen lock.",
        "idempotent",
        effect_note=_REGEN_NOTE,
    ),
    _command(
        "backup",
        "Copy portable coverage documents into one new archive.",
        "idempotent",
    ),
    _command(
        "restore",
        "Put a verified backup back into the selected portable snapshot directory.",
        "idempotent",
    ),
    _command(
        "verify",
        "Check every member of a backup archive against its manifest, without restoring.",
        "read_only",
    ),
    _command(
        "verify-backups",
        "Verify every backup archive in a directory, without restoring.",
        "read_only",
    ),
    _command(
        "check-backup",
        "Refuse when a backup directory has no fresh stamped archive.",
        "read_only",
    ),
    _command(
        "restore-drill",
        "Prove a backup archive restores into a fresh drill directory.",
        "idempotent",
    ),
    _command(
        "open",
        "Open the running dashboard in a browser. With -o json or --json,"
        " usage refusals are the stderr error envelope; a successful open"
        " still writes prose to stderr and nothing to stdout."
        " A retry inside the retention window launches no second tab"
        " for the same URL.",
        "idempotent",
        effect_note=(
            " A repeat run converges: it opens the same dashboard again and writes nothing."
        ),
    ),
    _command(
        "config",
        "Print the configuration serve would start with, without binding a port.",
        "read_only",
    ),
    _command(
        "schema",
        "Print the clispec 0.3 JSON document for this CLI.",
        "read_only",
    ),
)


def _copy_command(command: dict[str, Any]) -> dict[str, Any]:
    # One fresh copy per command, recursing through every mutable level it
    # holds (``output_fields`` included), so the copy isolates the caller
    # exactly as a deepcopy did.
    return cast("dict[str, Any]", copy_json_value(command))


def build_schema(path: str | None = None) -> dict[str, Any]:
    """The clispec 0.3 document, optionally filtered to one command path.

    Each call returns fresh dicts: ``_COMMANDS`` and ``_ITEMS``
    are module-level mutable state, and handing them out by reference let any
    caller that mutates the document (adds a field, renames a command) poison
    every later call in the process -- under the threaded server that is one
    request's output corrupting another's.
    """
    if path:
        # Filter before copying: copying every command to keep one of
        # them paid for sixteen commands' worth of fresh dicts per lookup.
        commands = [
            _copy_command(command)
            for command in _COMMANDS
            if command["name"] == path or command["name"].startswith(path + " ")
        ]
    else:
        commands = [_copy_command(command) for command in _COMMANDS]
    return {
        "clispec": "0.3",
        "name": "recoverage",
        "version": __version__,
        "description": "Coverage dashboard for binary-matching decompilation projects.",
        "output": {"tty": "text", "piped": "text"},
        "global_args": [
            {
                "name": "--output",
                "short": "-o",
                "type": "string",
                "enum": ["auto", "text", "json"],
                "default": "auto",
                "description": (
                    "Format before the subcommand. auto stays text."
                    " --json remains a synonym for json."
                ),
            },
            {
                "name": "--json",
                "type": "boolean",
                "description": "Write results to stdout as JSON. Same as -o json.",
            },
            {
                "name": "--version",
                "short": "-V",
                "type": "boolean",
                "description": "Show version and exit.",
            },
            {
                "name": "--no-color",
                "type": "boolean",
                "description": "Disable colored output. Honors NO_COLOR and TERM=dumb.",
            },
        ],
        "commands": commands,
        "errors": [
            {
                "kind": "usage",
                "exit_code": 2,
                "retryable": False,
                "description": "The arguments or RECOVERAGE_* values are not a valid invocation.",
            },
            {
                "kind": "unreadable",
                "exit_code": 2,
                "retryable": False,
                "description": (
                    "Coverage is present but cannot be read: a document that"
                    " does not parse, or the selected target's inputs cannot"
                    " be read. Exit 2 is shared with `usage`; the kind is how"
                    " a script tells the two apart."
                ),
            },
            {
                "kind": "failure",
                "exit_code": 1,
                "retryable": False,
                "description": (
                    "The command could not finish. A check that finds coverage"
                    " below the threshold uses this same code and prints the"
                    " verdict document on stdout. The ops commands are the"
                    " one declared exception (the backend wire contract):"
                    " their refusals exit 2 with the error document on"
                    " stdout (see their descriptions)."
                ),
            },
        ],
    }
