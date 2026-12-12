"""clispec 0.3 document for the recoverage CLI. No config, credentials, or network."""

from __future__ import annotations

lazy from typing import Any, cast

lazy from recoverage import __version__

_RETRY = (
    " No idempotency key is accepted, so a retry is not a safe substitute for"
    " knowing whether the first run finished."
)

_IDEMPOTENT_NOTE = (
    " A repeat run converges: a retry (stamped name, identical bytes, or an"
    " already-restored destination) is verified against what the first run"
    " left rather than rewriting it."
)

_ITEMS = [
    {"name": "items", "type": "array", "items": {"type": "object"}},
    {"name": "total", "type": "integer"},
]


def _copy_json_value(value: Any) -> Any:
    """A fresh copy of a JSON-shaped value (dicts/lists recurse, scalars pass).

    Not a deepcopy: its memo machinery is machinery this copy does not
    need, and every value this module holds is a plain container.  No
    saving figure is claimed for avoiding it; the exactness is what is
    pinned (``tests/test_api.py``, ``TestClispecCopyMatchesDeepcopy``).
    The copy recurses to whatever depth the value actually has rather than stopping
    at the levels ``_ITEMS`` holds today: a key added below the copied
    levels (a nested ``items`` schema) would otherwise stay aliased to the
    module-level literal, and a caller mutating a returned document would
    poison every later ``build_schema`` call in the process.
    """
    if isinstance(value, dict):
        return {key: _copy_json_value(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_copy_json_value(item) for item in value]
    return value


def _copy_items() -> list[dict[str, Any]]:
    # Fresh containers per call via the recursive ``_copy_json_value``, not a
    # deepcopy.  No figure is claimed for the saving; the exactness is what
    # is pinned (``tests/test_api.py``, ``TestClispecCopyMatchesDeepcopy``):
    # this copy equals a deepcopy of ``_ITEMS`` and isolates the caller from
    # it and from its siblings, and it recurses, so a level added to
    # ``_ITEMS`` is copied too rather than aliased.  Copy every key present
    # rather than naming the current ones: a key added to ``_ITEMS`` and
    # omitted here would be silently dropped from every bounded command's
    # schema while this copy still read as tested.
    return cast("list[dict[str, Any]]", _copy_json_value(_ITEMS))


def _command(
    name: str,
    description: str,
    effects: str,
    *,
    collection: bool = False,
) -> dict[str, Any]:
    text = description
    if effects == "non_idempotent":
        text += _RETRY
    elif effects == "idempotent":
        text += _IDEMPOTENT_NOTE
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
        "Start the coverage dashboard and serve it until the process is stopped.",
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
        "Answer one dispatched op: the JSON request on stdin, the reply on stdout.",
        "read_only",
    ),
    _command(
        "ops serve",
        "Serve the dispatched ops over HTTP: POST /<op> with a bearer token.",
        "read_only",
    ),
    _command(
        "regen",
        "Refresh the live project view; the only file written is the regen lock.",
        "idempotent",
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
        "Verify every stamped backup archive in a directory, without restoring.",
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
        "Open the running dashboard in a browser.",
        "non_idempotent",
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
    return cast("dict[str, Any]", _copy_json_value(command))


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
                "kind": "failure",
                "exit_code": 1,
                "retryable": False,
                "description": (
                    "The command could not finish. A check that finds coverage"
                    " below the threshold uses this same code and prints the"
                    " verdict document on stdout."
                ),
            },
        ],
    }
