"""Shared status colors, owned by relumea-brand and copied with provenance.

LIGHT mirrors the web word tokens. MARKER colors the sign before a status word in
a terminal, whose text keeps the terminal's own ink. TERMINAL colors the words
themselves, in tools that do not print the sign yet.
Keep verdicts, origin, activity and warnings semantically separate.
"""

LIGHT: dict[str, str] = {
    "exact": "#0c7040",
    "reloc": "#00686e",
    "proven": "#265937",
    "library": "#7a3b4f",
    "thunk": "#8a4a2b",
    "near": "#445b99",
    "warn": "#8a5a00",
    "stub": "#5f6673",
    "live": "#0b5c8a",
    "fail": "#a32318",
}

TERMINAL: dict[str, str] = {
    "exact": "#1e864f",
    "reloc": "#02828b",
    "proven": "#547f67",
    "library": "#af5a75",
    "thunk": "#b15f37",
    "near": "#6173ac",
    "stub": "#717581",
    "live": "#397ba8",
    "fail": "#bf544c",
    "warn": "#9a6d20",
}

MARKER_SIGN = "\u25a0"
MARKER_SIGN_ASCII = "*"
MARKER: dict[str, str] = {
    "exact": "#1c9758",
    "reloc": "#0c929c",
    "proven": "#628e75",
    "library": "#c76585",
    "thunk": "#c96b3d",
    "near": "#6d82c3",
    "stub": "#808491",
    "live": "#3f8bbe",
    "fail": "#d85e55",
    "warn": "#ae7b20",
}

RICH_STYLES: dict[str, str] = {
    "green": TERMINAL["exact"],
    "cyan": TERMINAL["live"],
    "blue": TERMINAL["near"],
    "magenta": TERMINAL["thunk"],
    "yellow": TERMINAL["warn"],
    "red": TERMINAL["fail"],
    "bold green": f"bold {TERMINAL['exact']}",
    "green bold": f"bold {TERMINAL['exact']}",
    "bold cyan": f"bold {TERMINAL['live']}",
    "cyan bold": f"bold {TERMINAL['live']}",
    "bold blue": f"bold {TERMINAL['near']}",
    "blue bold": f"bold {TERMINAL['near']}",
    "bold magenta": f"bold {TERMINAL['thunk']}",
    "magenta bold": f"bold {TERMINAL['thunk']}",
    "bold yellow": f"bold {TERMINAL['warn']}",
    "yellow bold": f"bold {TERMINAL['warn']}",
    "bold red": f"bold {TERMINAL['fail']}",
    "red bold": f"bold {TERMINAL['fail']}",
}
