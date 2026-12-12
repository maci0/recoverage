"""smoke.py — boot the dashboard against real coverage documents and probe it.

End-to-end server smoke for CI: builds a minimal ``db/coverage-FAKEDLL.toml``
matching rebrew's coverage schema (``tests/conftest.build_synthetic_coverage``,
reached through ``tools/_serve_harness.build_sample_db``), starts ``recoverage
serve`` on a random port, and probes the surfaces a browser hits: the SPA shell,
the health endpoint, a target's data API, and Potato Mode.  Exits non-zero on
any failed probe.

Usage::

    python tools/smoke.py                 # full smoke (expects success)
    python tools/smoke.py --expect-failure  # negative: corrupt coverage must fail

No rebrew needed — the documents are built from the shared synthetic schema, so
this runs entirely inside recoverage's own CI.
"""

from __future__ import annotations

import http.client
import json
import sys
lazy import argparse
lazy from pathlib import Path
lazy from typing import Any

lazy from _serve_harness import (
    build_sample_db,
    get,
    report_server_exit,
    running_server,
    scratch_project_dir,
    wait_for,
)


def _parse_health(body: bytes) -> dict[str, Any] | None:
    """The parsed health body as a dict, or None when it is not one."""
    try:
        parsed = json.loads(body)
    except UnicodeDecodeError, ValueError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _health_status(body: bytes) -> str | None:
    """The `status` field of a health body, or None when it carries none.

    The verdict is read off the parsed field, not by substring: a degraded
    body that quotes "healthy" in a config value, a reason string or a
    target name passed the old `b'"healthy"' in body` probe while the
    endpoint itself said degraded, so the smoke went green on a server
    that had failed to load coverage.  An unparseable body, or one whose
    `status` is not a string, decides nothing and reads as None.
    """
    parsed = _parse_health(body)
    if parsed is None:
        return None
    status = parsed.get("status")
    return status if isinstance(status, str) else None


#: A string only the served SPA shell carries: its <title>, which the relumea
#: brand spells in lowercase.
SHELL_MARKER = b"<title>recoverage</title>"

#: The title only Potato Mode's shell carries (``recoverage.potato``'s page
#: template).  A 200 for ``/potato`` carrying the SPA shell — or any other
#: document — is the swapped-template case this probe exists to refuse, and
#: the absence of the shell marker alone never proved Potato rendered.
POTATO_MARKER = b"<title>recoverage " + "·".encode() + b" Potato Mode</title>"


def _full_probe_ok(path: str, status: int, body: bytes) -> bool:
    """Whether one full-mode probe did the work its 200 claims.

    A bare 200 decides nothing: an empty or garbled body behind one passed
    every probe but the shell while the endpoint served no coverage at all,
    so the smoke went green on a server that answered without working. Each
    `/api/*` probe must carry a JSON object, and `/api/health` must still
    SAY healthy on this read — the wait above passed on some earlier body,
    and a flip to degraded after it is this probe's verdict to refuse.
    """
    if status != 200 or not body:
        return False
    if path == "/api/health":
        return _health_status(body) == "healthy"
    if path.startswith("/api/"):
        parsed = _parse_health(body)
        if parsed is None:
            return False
        # A JSON object alone is not the work: an endpoint that answered
        # ``{}`` for every read passed this probe while serving no
        # coverage at all, so each probed read must carry the key its
        # payload is about.  `/api/targets` is a list on the wire, which
        # `_parse_health`'s dict-or-None reading refuses outright -- it
        # stays on the dict arm only because every full-mode probe
        # below is a dict payload; a list payload would need its own arm
        # here rather than passing as an object.
        if path.endswith(("/data", "/stats")):
            sections = parsed.get("sections")
            return isinstance(sections, dict) and bool(sections)
        if path.endswith("/functions"):
            functions = parsed.get("functions")
            total = parsed.get("total")
            return (
                isinstance(functions, list)
                and isinstance(total, int)
                and not isinstance(total, bool)
                and total >= len(functions)
            )
        if path == "/api/targets":
            # The dict payload, not the list the server used to serve: an
            # empty object behind a 200 passed every other arm while the
            # target list it claims named no target at all, so the smoke
            # went green on a dashboard with nothing to open. The build
            # under probe declares FAKEDLL, so the list it carries must
            # name it -- the ``[]``/``{}`` verdict this arm exists to refuse.
            targets = parsed.get("targets")
            unreadable = parsed.get("unreadable")
            return (
                isinstance(targets, list)
                and isinstance(unreadable, list)
                and not unreadable
                and any(isinstance(row, dict) and row.get("id") == "FAKEDLL" for row in targets)
            )
        # An `/api/*` read with no arm above carries no proof its payload
        # is about anything: ``{}`` passed here while serving no coverage,
        # so an unarmed path refuses rather than returning True on shape.
        return False
    if path in ("/", "/index.html"):
        return SHELL_MARKER in body and POTATO_MARKER not in body
    if path == "/potato":
        return POTATO_MARKER in body and SHELL_MARKER not in body
    # No arm names this path, so its 200 proves nothing about the work it
    # claims: refuse it rather than passing on status alone.
    return False


def smoke(project_dir: Path, *, expect_failure: bool = False) -> int:
    db = build_sample_db(project_dir)
    if not db.is_file():
        # Not an assert: `python -O` strips those, and the stripped line probes
        # a server nobody built.
        print("sample coverage document not built")
        return 1

    if expect_failure:
        db.write_text("corrupt!", encoding="utf-8", newline="")  # break the document

    # One keep-alive connection carries the health wait and every probe:
    # the harness's `get` opens (and the server accepts, threads, and tears
    # down) a fresh TCP connection per call, and the health wait polls for
    # up to 30 s against a not-yet-listening server.  The server speaks
    # HTTP/1.1 keep-alive (`devserver._KeepAliveRequestHandler`), so one
    # connection serves them all; a refused connect or a dropped socket
    # falls back to the harness's own per-call answer on a down server.
    with running_server(project_dir) as (port, proc):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)

        def probe(path: str) -> tuple[int, bytes]:
            try:
                conn.request("GET", path, headers={"Accept-Encoding": "identity"})
                resp = conn.getresponse()
                return resp.status, resp.read()
            except ConnectionRefusedError, OSError, http.client.HTTPException:
                conn.close()
                return get(port, path)

        # A healthy verdict needs the body's status, not only the 200: a
        # corrupt document also answers 200 with "degraded" (the shell
        # serves its empty state), so waiting on the code alone lets the
        # full smoke pass a server that already failed to load coverage.
        # In expect_failure mode degraded IS the pass; in full mode it is
        # a failure this probe must keep waiting for healthy — and then
        # fail — rather than accepting the first 200 it sees.
        wanted_health = "degraded" if expect_failure else "healthy"

        def _health_ok() -> bool:
            status, body = probe("/api/health")
            if status != 200:
                return False
            # One parse: ``_parse_health`` reads the body and the status
            # field off that parse, instead of ``_health_status`` parsing
            # the same bytes a second time inside the wait's every poll.
            parsed = _parse_health(body)
            if parsed is None:
                return False
            status_value = parsed.get("status")
            return isinstance(status_value, str) and status_value == wanted_health

        if not wait_for(_health_ok):
            print("server never became healthy")
            report_server_exit(proc)
            return 1

        if expect_failure:
            # Corrupt coverage: the dashboard must report a degraded health status
            # (the SPA shell still serves 200 with its empty state — that is
            # the designed degradation, not a healthy server). Re-probe, not
            # reuse the wait's answer: the wait passed on SOME body, and the
            # verdict here is on the body this line reads, status included,
            # so a later healthy flip cannot pass on an earlier degraded.
            status, body = probe("/api/health")
            # One parse serves both reads below (status and db.unreadable):
            # ``_health_status`` re-parsing this body would cost a second
            # parse for the same verdict.
            parsed = _parse_health(body)
            health_status = parsed.get("status") if parsed is not None else None
            if status != 200 or health_status != "degraded":
                print(f"expected degraded health but got status {status}: {body[:120]!r}")
                return 1
            # Degraded alone is not the verdict: the corrupt document must
            # have degraded THIS server. Any degraded reason (a stale db, a
            # dead watcher, a saturated stream) passes the line above, and
            # the reasons list itself is log-only (folded into the health
            # transition line, never served), so name the SERVED evidence
            # here: db.unreadable, the documents the reader skipped. A
            # degraded server with none decided nothing about the planted
            # corrupt document.
            db_block = parsed.get("db") if parsed is not None else None
            unreadable = (db_block.get("unreadable") if isinstance(db_block, dict) else None) or []
            if not unreadable:
                print(
                    "degraded without an unreadable document; "
                    f"planted fault unproven: {unreadable!r}"
                )
                return 1
            print("negative smoke passed (corrupt coverage reported as degraded)")
            return 0

        probes = {
            "/": 200,  # SPA shell
            "/api/health": 200,
            "/api/targets": 200,
            "/api/targets/FAKEDLL/data": 200,
            "/api/targets/FAKEDLL/stats": 200,
            "/api/targets/FAKEDLL/functions": 200,
            "/potato": 200,  # Potato Mode
        }
        # The cases this smoke owes, named independently of the dict below:
        # a dropped or renamed entry must refuse the run rather than pass
        # on the remainder (400 if _full_probe_ok is unarmed for any).
        expected = {
            "/",
            "/api/health",
            "/api/targets",
            "/api/targets/FAKEDLL/data",
            "/api/targets/FAKEDLL/stats",
            "/api/targets/FAKEDLL/functions",
            "/potato",
        }
        if set(probes) != expected:
            print(
                f"probe cases {sorted(probes)} != expected {sorted(expected)};"
                " refusing the run"
            )
            return 1
        failed = 0
        probed = 0
        for path, want in probes.items():
            status, body = probe(path)
            probed += 1
            ok = _full_probe_ok(path, status, body) and status == want
            if not ok:
                failed += 1
            print(f"[{'PASS' if ok else 'FAIL'}] {path} -> {status}")
        if probed != len(probes):
            print(f"probed {probed} of {len(probes)} cases; refusing the run")
            return 1
        return 1 if failed else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Boot and probe the dashboard.")
    parser.add_argument(
        "--expect-failure",
        action="store_true",
        help="Negative smoke: corrupt coverage must not serve 200s.",
    )
    args = parser.parse_args(argv)

    with scratch_project_dir() as project_dir:
        return smoke(project_dir, expect_failure=args.expect_failure)


if __name__ == "__main__":
    sys.exit(main())
