"""Lint the shipped assets and the HTML the dashboard serves with pinned Biome."""

from __future__ import annotations

import json
import os
import signal
import sys
from contextlib import suppress
from html.parser import HTMLParser
from pathlib import Path
from typing import override
lazy import subprocess

lazy from _serve_harness import (
    build_sample_db,
    get,
    report_server_exit,
    running_server,
    scratch_project_dir,
    wait_for,
)

lazy from recoverage.potato import _RENDER_ERROR_BODY, _db_unavailable_page, _no_data_page
lazy from recoverage.server import _UNAUTHORIZED_HTML, _html_error

REPO_ROOT = next(p for p in Path(__file__).resolve().parents if (p / "pyproject.toml").is_file())
#: The Biome JS launcher, run under node explicitly. ``node_modules/.bin/biome``
#: is a ``.cmd`` shim on Windows (`biome.cmd`), which CreateProcess cannot exec
#: directly (WinError 193) — Python would need ``cmd.exe /c``, and PATH lookup
#: of the shim name needs ``shutil.which``'s PATHEXT handling besides. Running
#: the package's own ``bin/biome`` entry (a node script on every platform)
#: under ``node`` is the one spelling that works where the tree is edited:
#: Windows included, and the CI matrix here claims it.
BIOME = REPO_ROOT / "node_modules" / "@biomejs" / "biome" / "bin" / "biome"
ASSETS_DIR = REPO_ROOT / "src" / "recoverage" / "assets"
RUNNER_UNAVAILABLE = 3
BIOME_TIMEOUT_SECONDS = 600.0

CSS_CANARY = "\n.biome-canary{colr:red}\n"
HTML_CANARY = "\n<div><div></div>\n"
CSS_DIAGNOSTIC = "lint/correctness/noUnknownProperty"


class DocumentChecks(HTMLParser):
    """Check document conventions that Biome's HTML parser accepts without a finding."""

    def __init__(self, *, check_links: bool) -> None:
        super().__init__()
        self.check_links = check_links
        self.link_name: str | None = None
        self.doctype = False
        self.title = ""
        self.in_title = False
        self.ids: set[str] = set()
        self.errors: list[str] = []

    @override
    def handle_decl(self, decl: str) -> None:
        self.doctype |= decl.lower() == "doctype html"

    @override
    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.in_title = tag == "title"
        attributes = dict(attrs)
        if self.check_links and tag == "a" and "href" in attributes:
            self.link_name = attributes.get("aria-label") or ""
        elif self.link_name is not None and tag == "img":
            self.link_name += attributes.get("alt") or ""
        name = attributes.get("id")
        if name is not None:
            if name in self.ids:
                self.errors.append(f"duplicate id {name!r}")
            self.ids.add(name)

    @override
    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self.in_title = False
        if tag == "a" and self.link_name is not None:
            if not self.link_name.strip():
                self.errors.append("unnamed link")
            self.link_name = None

    @override
    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title += data
        if self.link_name is not None:
            self.link_name += data


def check_documents(paths: list[Path], *, potato: bool = False) -> int:
    clean = True
    for path in paths:
        parser = DocumentChecks(check_links=potato)
        # newline="" on every text read/write here: the default universal-
        # newline mode translates CRLF to LF on read and LF to the platform
        # linesep on write, so on Windows the canaries below would be
        # written CRLF while the page at line 258 is pinned LF, and Biome
        # would judge bytes no page ever served.
        parser.feed(path.read_text(encoding="utf-8", newline=""))
        parser.close()
        if not parser.doctype:
            parser.errors.append("missing HTML doctype")
        if not parser.title.strip():
            parser.errors.append("missing document title")
        for error in parser.errors:
            print(f"{path}: {error}", file=sys.stderr)
            clean = False
    return 0 if clean else 1


def run_biome(paths: list[Path], *, potato: bool = False, expected: str | None = None) -> int:
    cmd = [
        "node",
        str(BIOME),
        "lint",
        "--error-on-warnings",
        "--config-path",
        str(REPO_ROOT / "biome.json"),
    ]
    if potato:
        # Potato's documented keyboard shortcuts use accesskey. The grid's
        # graphical links carry aria-label, which useAnchorContent overlooks.
        cmd.extend(("--skip=a11y/noAccessKey", "--skip=a11y/useAnchorContent"))
    if expected:
        cmd.append("--reporter=json")
    cmd.extend(str(path) for path in paths)
    env = os.environ.copy()
    env.pop("BIOME_BINARY", None)
    capture = subprocess.PIPE if expected else None
    own_group = os.name == "posix"
    try:
        with subprocess.Popen(
            cmd, env=env, stdout=capture, stderr=capture, start_new_session=own_group
        ) as process:
            try:
                stdout, stderr = process.communicate(timeout=BIOME_TIMEOUT_SECONDS)
            except subprocess.TimeoutExpired:
                # The npm launcher starts a native child that must also stop.
                if own_group:
                    with suppress(ProcessLookupError):
                        os.killpg(process.pid, signal.SIGKILL)
                else:
                    process.kill()
                process.communicate()
                print(f"Biome timed out after {BIOME_TIMEOUT_SECONDS:.0f}s", file=sys.stderr)
                return RUNNER_UNAVAILABLE
    except OSError as exc:
        print(f"could not run Biome: {exc}", file=sys.stderr)
        return RUNNER_UNAVAILABLE

    if expected is None:
        return process.returncode
    try:
        diagnostics = json.loads(stdout)["diagnostics"]
    except ValueError, KeyError:
        diagnostics = []
    if process.returncode == 1 and any(
        diagnostic["category"] == expected
        and Path(diagnostic["location"]["path"]).name == paths[0].name
        for diagnostic in diagnostics
    ):
        return 0
    print(f"Biome did not report {expected} for the canary {paths[0]}:", file=sys.stderr)
    print(stderr.decode("utf-8", errors="replace"), file=sys.stderr)
    return 1 if process.returncode in (0, 1) else RUNNER_UNAVAILABLE


def lint_static_assets(scratch: Path) -> int:
    shell = ASSETS_DIR / "index.html"
    style = ASSETS_DIR / "style.css"
    for source, suffix, expected in (
        (style, CSS_CANARY, CSS_DIAGNOSTIC),
        (shell, HTML_CANARY, "parse"),
    ):
        canary = scratch / f"canary-{source.name}"
        canary.write_text(
            source.read_text(encoding="utf-8", newline="") + suffix, encoding="utf-8", newline=""
        )
        if rc := run_biome([canary], expected=expected):
            return rc
    return check_documents([shell]) or run_biome([shell, style, ASSETS_DIR / "print.css"])


def lint_served_canary(scratch: Path, spa: Path) -> int:
    """Prove the served shell is checked for HTML and embedded CSS independently."""
    shell = spa.read_text(encoding="utf-8", newline="")
    for name, document, expected in (
        ("canary-spa-html.html", shell + HTML_CANARY, "parse"),
        (
            "canary-spa-css.html",
            shell.replace("</head>", f"<style>{CSS_CANARY}</style></head>"),
            CSS_DIAGNOSTIC,
        ),
    ):
        canary = scratch / name
        canary.write_text(document, encoding="utf-8", newline="")
        if rc := run_biome([canary], expected=expected):
            return rc
    return 0


def main() -> int:
    if not BIOME.is_file():
        print("Biome not found; run `bun install` first.")
        return RUNNER_UNAVAILABLE

    with scratch_project_dir() as project_dir:
        rc = lint_static_assets(project_dir)
        if rc != 0:
            print("static-asset lint failed")
            return rc

        if not build_sample_db(project_dir).is_file():
            print("sample coverage document not built")
            return 1

        with running_server(project_dir) as (port, proc):
            if not wait_for(lambda: get(port, "/api/health")[0] == 200):
                print("server never became healthy")
                report_server_exit(proc)
                return 1

            docs: dict[str, Path] = {}
            for path, name in (
                ("/", "spa.html"),
                ("/potato", "potato.html"),
                ("/potato?view=functions", "potato-functions.html"),
            ):
                status, body = get(port, path)
                if status != 200:
                    print(f"GET {path} -> {status}; cannot lint served document")
                    return 1
                (project_dir / name).write_bytes(body)
                docs[name] = project_dir / name

            if rc := lint_served_canary(project_dir, docs["spa.html"]):
                return rc

            unauthorized = project_dir / "unauthorized.html"
            unauthorized.write_bytes(_UNAUTHORIZED_HTML)
            strict_pages = [docs["spa.html"], unauthorized]
            for name, document in (
                ("potato-503.html", str(_db_unavailable_page(()).body)),
                (
                    "potato-503-unreadable.html",
                    str(
                        _db_unavailable_page(
                            [{"file": "coverage-X.toml", "target": "X", "error": "<bad>"}]
                        ).body
                    ),
                ),
                ("potato-500.html", _RENDER_ERROR_BODY),
                (
                    "browser-405.html",
                    _html_error(405, "TRACE is not allowed on /. Allowed: GET, HEAD.").decode(
                        "utf-8"
                    ),
                ),
                (
                    "browser-500.html",
                    _html_error(500, "the server log names the cause").decode("utf-8"),
                ),
                ("potato-no-data.html", _no_data_page("SOME_TARGET", None)),
                ("potato-no-data-unreadable.html", _no_data_page("SOME_TARGET", "<bad>")),
            ):
                page = project_dir / name
                page.write_text(document, encoding="utf-8", newline="")
                strict_pages.append(page)

            potato_pages = [docs["potato.html"], docs["potato-functions.html"]]
            rc = (
                check_documents(strict_pages)
                or check_documents(potato_pages, potato=True)
                or run_biome(strict_pages)
                or run_biome(potato_pages, potato=True)
            )
            if rc:
                print("served-document lint failed")
                return rc

    print("HTML/CSS lint passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
