"""``recoverage ops serve`` answers the same ops as ``dispatch`` over rebrew's HTTP server."""

import http.client
import importlib.util
import json
import logging
import os
import re
import secrets
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, override

import pytest
from conftest import contract_module_level_gate
from test_ops_retained import request_for

from recoverage import __version__, ops

if importlib.util.find_spec("rebrew.coverage.input_contract") is None:
    contract_module_level_gate()

START_TIMEOUT = 30.0
# A token that clears the length and variety floors (config.validate_token
# refuses a repeated low-variety value), for tests whose subject is some
# other refusal downstream of token validation.
_VALID_OPS_TOKEN = "tK9xQ2m7Vp4Lz8Nr6Bw3Hs5Yd1Fj0CeAu4Gk7Rq2"
SPAN_KIND_SERVER = 2  # OTLP SpanKind
CALL_TIMEOUT = 60.0


def _start(
    workspace: Path,
    store: Path,
    token: str,
    extra_env: dict[str, str] | None = None,
    stderr: Any = subprocess.DEVNULL,
) -> tuple[subprocess.Popen[str], int]:
    env = {**os.environ, "RECOVERAGE_OPS_TOKEN": token, **(extra_env or {})}
    # A caller that discards stderr still gets it in a start failure: the
    # child's output and (PYTHONFAULTHANDLER, dumped on SIGABRT below) the
    # stack it was stuck on, instead of a bare timeout.
    stderr_log = workspace.parent / "ops-serve.stderr"
    if stderr is subprocess.DEVNULL:
        env["PYTHONFAULTHANDLER"] = "1"
        stderr = stderr_log.open("wb")
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "recoverage",
            "ops",
            "serve",
            "--port",
            "0",  # the server allow-lists the port it bound and prints it
            "--workspace",
            str(workspace),
            "--filestore",
            str(store),
        ],
        env=env,
        stdout=subprocess.PIPE,
        stderr=stderr,
        text=True,
    )
    if hasattr(stderr, "name") and stderr.name == str(stderr_log):
        stderr.close()
    assert proc.stdout is not None
    # The deadline is checked between reads, so a child that prints nothing
    # blocks readline() past it: bound the read itself with a thread whose
    # join carries the timeout, and take the line only when one arrived.
    # A verdict that never arrives must fail at START_TIMEOUT, not hang the
    # suite on a silent child's pipe.
    stdout = proc.stdout
    assert stdout is not None
    lines: list[str] = []

    def _readline() -> None:
        lines.append(stdout.readline())

    reader = threading.Thread(target=_readline, daemon=True)
    reader.start()
    deadline = time.monotonic() + START_TIMEOUT
    while time.monotonic() < deadline:
        reader.join(timeout=0.1)
        if lines:
            break
        if proc.poll() is not None:
            reader.join(timeout=1)
            break
        if not reader.is_alive():
            break
    # A reader still blocked past the deadline has delivered no verdict: its
    # empty list would fall through to the kill below and report a slow start
    # as "did not start". Refuse it instead, naming the timeout, so the two
    # failures stay distinguishable in the failure line. Reap before raising,
    # as the bad-banner arm below does: the exception escapes before any
    # caller holds the process, so an unreaped child would outlive the test
    # (still bound to its port, still holding the pipe the reader blocks on)
    # with no fixture left to terminate it.
    if not lines:
        if proc.poll() is None:
            if os.name == "nt":
                proc.kill()
            else:
                import signal

                proc.send_signal(signal.SIGABRT)
            proc.wait(timeout=CALL_TIMEOUT)
        reader.join(timeout=1)
        if not reader.is_alive():
            proc.stdout.close()
        captured = (
            stderr_log.read_text(encoding="utf-8", errors="replace")
            if stderr_log.exists()
            else "(stderr not captured)"
        )
        raise AssertionError(
            f"ops serve banner not read within {START_TIMEOUT}s; child stderr:\n{captured}"
        )
    line = lines[0]
    if "serving recoverage ops on" in line:
        return proc, int(line.rsplit(":", 1)[1])
    # Reaped and closed here, as every caller does on its own exit: left open, the
    # pipe is finalized in whichever later test runs the collector, and fails that
    # test with a ResourceWarning (test_potato, Windows run 46577659196).
    # The reader may still be blocked in readline() when the child (or a
    # grandchild inheriting stdout) exits without a banner: closing the pipe
    # under it blocks until EOF arrives, so reap first and close only once
    # the reader is done; a reader still alive after the reap owns the pipe
    # until it returns and is left to the collector rather than closed here.
    proc.kill()
    proc.wait(timeout=CALL_TIMEOUT)
    reader.join(timeout=1)
    if not reader.is_alive():
        proc.stdout.close()
    raise AssertionError("ops serve did not start")


def _post(
    port: int,
    path: str,
    body: bytes,
    token: str | None,
    headers: dict[str, str] | None = None,
) -> tuple[int, bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=CALL_TIMEOUT)
    headers = {"Content-Type": "application/json", **(headers or {})}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    conn.request("POST", path, body, headers)
    response = conn.getresponse()
    return response.status, response.read()


def _in_flight(port: int, token: str) -> int:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=CALL_TIMEOUT)
    conn.request("GET", "/metrics", headers={"Authorization": f"Bearer {token}"})
    text = conn.getresponse().read().decode()
    conn.close()
    return int(
        next(
            line for line in text.splitlines() if line.startswith("rebrew_ops_in_flight ")
        ).split()[1]
    )


def test_remote_bind_needs_the_allow_remote_ack(tmp_path: Path, monkeypatch: Any) -> None:
    """A non-loopback --host is refused before binding without RECOVERAGE_ALLOW_REMOTE.

    The token is mandatory, so the dashboard's token half of the remote-bind
    gate is already met; the acknowledgment half is what was missing here --
    `--host 0.0.0.0` started the plaintext token endpoint on every interface
    with no confirmation the operator meant to publish it.
    """
    from typer.testing import CliRunner

    workspace, store = tmp_path / "workspace", tmp_path / "store"
    workspace.mkdir()
    store.mkdir()
    monkeypatch.setenv("RECOVERAGE_OPS_TOKEN", secrets.token_hex(20))
    monkeypatch.delenv("RECOVERAGE_ALLOW_REMOTE", raising=False)
    result = CliRunner().invoke(
        ops.app,
        [
            "serve",
            "--port",
            "0",
            "--host",
            "0.0.0.0",
            "--workspace",
            str(workspace),
            "--filestore",
            str(store),
        ],
    )
    assert result.exit_code == 2
    assert "RECOVERAGE_ALLOW_REMOTE" in result.output
    assert "serving recoverage ops" not in result.output
    assert "Traceback" not in result.output


def test_serve_refuses_a_malformed_allow_remote(tmp_path: Path, monkeypatch: Any) -> None:
    """A garbage ``RECOVERAGE_ALLOW_REMOTE`` is a startup refusal, not a traceback.

    The value was read only on the non-loopback arm, so a remote bind hit
    an uncaught ``ConfigError`` traceback and a loopback bind silently
    ignored the operator's value. Both arms now read it through the
    dashboard gate and refuse with exit 2 before binding.
    """
    from typer.testing import CliRunner

    workspace, store = tmp_path / "workspace", tmp_path / "store"
    workspace.mkdir()
    store.mkdir()
    monkeypatch.setenv("RECOVERAGE_OPS_TOKEN", secrets.token_hex(20))
    monkeypatch.setenv("RECOVERAGE_ALLOW_REMOTE", "garbage")
    for host in ("0.0.0.0", "127.0.0.1"):
        result = CliRunner().invoke(
            ops.app,
            [
                "serve",
                "--port",
                "0",
                "--host",
                host,
                "--workspace",
                str(workspace),
                "--filestore",
                str(store),
            ],
        )
        assert result.exit_code == 2, (host, result.output)
        assert "RECOVERAGE_ALLOW_REMOTE" in result.output
        assert "Traceback" not in result.output
        assert "serving recoverage ops" not in result.output


def test_serve_refuses_a_set_but_empty_snapshots(tmp_path: Path, monkeypatch: Any) -> None:
    """``ops serve`` validates ``RECOVERAGE_SNAPSHOTS`` like ``ops call`` does.

    The serving path never read it (an op's explicit project wins), so
    only ``ops call`` refused a set-but-empty value at startup; serve
    started and left the malformed value to surface per request.
    """
    from typer.testing import CliRunner

    workspace, store = tmp_path / "workspace", tmp_path / "store"
    workspace.mkdir()
    store.mkdir()
    monkeypatch.setenv("RECOVERAGE_OPS_TOKEN", secrets.token_hex(20))
    monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", "")
    result = CliRunner().invoke(
        ops.app,
        [
            "serve",
            "--port",
            "0",
            "--workspace",
            str(workspace),
            "--filestore",
            str(store),
        ],
    )
    assert result.exit_code == 2
    assert "RECOVERAGE_SNAPSHOTS" in result.output
    assert "Traceback" not in result.output
    assert "serving recoverage ops" not in result.output


def test_serve_refuses_set_but_empty_envvar_settings(tmp_path: Path, monkeypatch: Any) -> None:
    """Typer drops a set-but-empty envvar; serve reads it directly instead.

    ``RECOVERAGE_OPS_HOST=''`` bound loopback, ``RECOVERAGE_OPS_PORT=''``
    and ``RECOVERAGE_OPS_CONCURRENCY=''`` read as unset (missing/default),
    and ``RECOVERAGE_OPS_FILESTORE=''`` read as no store -- each the
    silent-default spelling the dashboard readers refuse for their own
    settings. ``RECOVERAGE_OPS_ALLOWED_HOSTS=''`` and
    ``RECOVERAGE_OTLP_ENDPOINT=''`` are the same spelling on the two
    string-default options: the first allow-listed nothing while
    believed to name hosts, the second left trace export silently off.
    Every arm is refused before binding, naming its variable.
    """
    from typer.testing import CliRunner

    workspace, store = tmp_path / "workspace", tmp_path / "store"
    workspace.mkdir()
    store.mkdir()
    monkeypatch.setenv("RECOVERAGE_OPS_TOKEN", secrets.token_hex(20))
    cases = (
        ("RECOVERAGE_OPS_HOST", "set but empty"),
        ("RECOVERAGE_OPS_PORT", "not an integer"),
        ("RECOVERAGE_OPS_CONCURRENCY", "not an integer"),
        ("RECOVERAGE_OPS_FILESTORE", "set but empty"),
        ("RECOVERAGE_OPS_ALLOWED_HOSTS", "set but empty"),
        ("RECOVERAGE_OTLP_ENDPOINT", "set but empty"),
    )
    for name, needle in cases:
        monkeypatch.setenv(name, "")
        args = ["serve", "--workspace", str(workspace), "--filestore", str(store)]
        if name != "RECOVERAGE_OPS_PORT":
            args += ["--port", "0"]
        if name == "RECOVERAGE_OPS_FILESTORE":
            args = ["serve", "--port", "0", "--workspace", str(workspace)]
        result = CliRunner().invoke(ops.app, args)
        assert result.exit_code == 2, (name, result.output)
        assert needle in result.output, (name, result.output)
        assert "Traceback" not in result.output
        assert "serving recoverage ops" not in result.output
        monkeypatch.delenv(name)


@pytest.mark.skipif(
    os.name == "nt",
    reason="Windows cannot deliver SIGTERM: Popen.terminate calls TerminateProcess, "
    "which ends the server without draining the call in flight.",
)
def test_sigterm_drains_the_call_in_flight_and_exits_0(tmp_path: Path) -> None:
    """The call holding a slot when SIGTERM arrives is answered before the process exits."""
    workspace, store = tmp_path / "workspace", tmp_path / "store"
    workspace.mkdir()
    store.mkdir()
    body = json.dumps(request_for(workspace / "one", store, "one")).encode()
    token = secrets.token_hex(16)
    proc, port = _start(workspace, store, token)
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=CALL_TIMEOUT)
        conn.putrequest("POST", "/recoverage.coverage_plan")
        for name, value in (
            ("Content-Type", "application/json"),
            ("Authorization", f"Bearer {token}"),
            ("Content-Length", str(len(body))),
        ):
            conn.putheader(name, value)
        conn.endheaders()
        conn.send(body[:1])
        # The server holds the call's slot while it reads the rest of the body.
        # Poll at a bounded cadence: a bare spin here is thousands of
        # /metrics requests a second for as long as the server takes to
        # read the partial body, each one a connection the ops server has
        # to admit, route and meter.
        deadline = time.monotonic() + CALL_TIMEOUT
        # The poll runs on the wall clock only as a hang bound: the verdict
        # is the slot count reaching 1, never how fast it got there, so a
        # loaded runner waits longer instead of failing an unchanged build.
        while _in_flight(port, token) != 1:
            assert time.monotonic() < deadline, "the call never took a slot"
            time.sleep(0.05)
        proc.terminate()
        conn.send(body[1:])
        response = conn.getresponse()
        assert response.status == 200, response.read()
        assert proc.wait(timeout=CALL_TIMEOUT) == 0
    finally:
        if proc.poll() is None:
            proc.kill()
            # kill() only signals: without the wait the child is reaped by
            # nobody, and closing its stdout here would report a drained
            # exit from a process still running. The wait is the verdict
            # that the slot the SIGTERM test drained on actually closed.
            proc.wait(timeout=CALL_TIMEOUT)
        assert proc.stdout is not None
        proc.stdout.close()


def test_serve_answers_ops_with_the_bearer_token(tmp_path: Path) -> None:
    workspace, store = tmp_path / "workspace", tmp_path / "store"
    workspace.mkdir()
    store.mkdir()
    request = request_for(workspace / "one", store, "one")
    token = secrets.token_hex(16)
    proc, port = _start(workspace, store, token)
    try:
        body = json.dumps(request).encode()
        status, reply = _post(port, "/recoverage.coverage_plan", body, token)
        assert status == 200, reply
        direct_status, direct = ops.dispatch(
            ops.WorkerConfig(workspace=workspace.resolve(), filestore=store.resolve()),
            "recoverage.coverage_plan",
            body,
        )
        assert direct_status == 200
        assert json.loads(reply) == json.loads(direct)
        assert _post(port, "/recoverage.coverage_plan", body, None)[0] == 401
        assert _post(port, "/recoverage.coverage_plan", body, "x" * 32)[0] == 401
        status, reply = _post(port, "/recoverage.nope", b"{}", token)
        assert status == 404 and json.loads(reply)["error"] == "unknown-op"
        outside = json.dumps(
            {"project_dir": str(tmp_path), "sha256": "a" * 64, "min_coverage": 0}
        ).encode()
        status, reply = _post(port, "/recoverage.coverage_gate", outside, token)
        assert status == 400 and json.loads(reply)["error"] == "invalid-request"
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=30)
            raise
        finally:
            assert proc.stdout is not None
            proc.stdout.close()


def test_serve_counts_a_non_utf8_token_by_its_bytes(tmp_path: Path) -> None:
    """The token-length check must not raise on a non-UTF-8 env value."""
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "recoverage",
            "ops",
            "serve",
            "--port",
            "0",
            "--workspace",
            str(tmp_path / "missing"),
        ],
        env={**os.environ, "RECOVERAGE_OPS_TOKEN": _VALID_OPS_TOKEN + "ÿ"},
        capture_output=True,
        text=True,
        timeout=START_TIMEOUT,
        check=False,
    )
    assert "UnicodeEncodeError" not in result.stderr
    assert "must hold at least" not in result.stderr


def test_serve_accepts_a_base64_token(tmp_path: Path) -> None:
    """The ops token travels only in a bearer header, so `+ / =` are fine in it."""
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "recoverage",
            "ops",
            "serve",
            "--port",
            "0",
            "--workspace",
            str(tmp_path / "missing"),
        ],
        env={**os.environ, "RECOVERAGE_OPS_TOKEN": "tK9xQ2m7Vp4Lz8Nr6Bw3Hs5Yd1Fj0CeAu4Gk7Rq2+/=;%"},
        capture_output=True,
        text=True,
        timeout=START_TIMEOUT,
        check=False,
    )
    assert result.returncode == ops.EXIT_ERROR
    assert "RECOVERAGE_OPS_TOKEN" not in result.stderr, result.stderr
    assert "--workspace" in result.stderr, result.stderr


def test_serve_refuses_a_short_token_and_a_missing_workspace(tmp_path: Path) -> None:
    for token, extra in (("short", ["--workspace", str(tmp_path)]), (_VALID_OPS_TOKEN, [])):
        result = subprocess.run(
            [sys.executable, "-m", "recoverage", "ops", "serve", "--port", "0", *extra],
            env={**os.environ, "RECOVERAGE_OPS_TOKEN": token},
            capture_output=True,
            text=True,
            timeout=START_TIMEOUT,
            check=False,
        )
        assert result.returncode == ops.EXIT_ERROR, result.stderr


def test_serve_startup_refusals_follow_the_global_json_choice(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """A global ``-o json`` envelopes ops startup refusals; text stays prose.

    The schema declared the envelope for ``ops serve`` refusals, but they
    were written as bare prose on stderr whatever the invocation named,
    so a script asking for JSON got a line no parser could read. The
    choice crosses to ``ops`` through the contextvar the root callback
    stores (``ops`` cannot import ``cli`` at the mount), and the standalone
    ``ops.app`` callback resets it so a mounted ``-o json`` run earlier in
    the same process cannot envelope a later standalone text refusal.
    """
    from typer.testing import CliRunner

    from recoverage.cli import app as root_app

    runner = CliRunner()
    monkeypatch.delenv("RECOVERAGE_OPS_TOKEN", raising=False)
    # -o json: one envelope line on stderr, nothing on stdout, exit 2.
    result = runner.invoke(root_app, ["-o", "json", "ops", "serve", "--port", "18099"])
    assert result.exit_code == ops.EXIT_ERROR, result.output
    lines = [line for line in result.stderr.splitlines() if line.strip()]
    assert len(lines) == 1, result.stderr
    envelope = json.loads(lines[-1])
    assert envelope["error"]["kind"] == "usage"
    assert "RECOVERAGE_OPS_TOKEN" in envelope["error"]["message"]
    assert result.stdout.strip() == ""
    # Text mode is unchanged prose.
    result = runner.invoke(root_app, ["ops", "serve", "--port", "18099"])
    assert result.exit_code == ops.EXIT_ERROR, result.output
    assert "Error: RECOVERAGE_OPS_TOKEN" in result.stderr
    # A bad --workspace (behind a valid token) envelopes the same way.
    monkeypatch.setenv("RECOVERAGE_OPS_TOKEN", _VALID_OPS_TOKEN)
    result = runner.invoke(
        root_app,
        ["-o", "json", "ops", "serve", "--port", "18099", "--workspace", str(tmp_path / "nope")],
    )
    assert result.exit_code == ops.EXIT_ERROR, result.output
    assert "--workspace" in json.loads(result.stderr.strip().splitlines()[-1])["error"]["message"]
    # The standalone app must not inherit the mounted run's choice.
    result = runner.invoke(ops.app, ["serve", "--port", "18099"])
    assert result.exit_code == ops.EXIT_ERROR, result.output
    assert result.output.strip().startswith("Error:"), result.output


def test_call_startup_refusal_envelopes_under_global_json(tmp_path: Path) -> None:
    """``ops call``'s pre-reply refusal: envelope on stderr, stdout untouched.

    stdout is the wire reply channel, so the refusal can never carry the
    reply document there; under ``-o json`` it is the cli envelope on
    stderr instead, and the exit stays the wire contract's 2.
    """
    from typer.testing import CliRunner

    from recoverage.cli import app as root_app

    result = CliRunner().invoke(
        root_app,
        [
            "--json",
            "ops",
            "call",
            "recoverage.coverage_gate",
            "--workspace",
            str(tmp_path / "nope"),
        ],
        input="{}",
    )
    assert result.exit_code == ops.EXIT_ERROR, result.output
    assert result.stdout.strip() == ""
    envelope = json.loads(result.stderr.strip().splitlines()[-1])
    assert envelope["error"]["kind"] == "usage"
    assert "--workspace" in envelope["error"]["message"]


def test_serve_shutdown_continues_cleanup_after_a_drain_failure(
    tmp_path: Path, monkeypatch: Any, caplog: Any
) -> None:
    """A failing drain must not skip close/telemetry/signal restore."""
    import logging

    from typer.testing import CliRunner

    workspace, store = tmp_path / "workspace", tmp_path / "store"
    workspace.mkdir()
    store.mkdir()
    calls: list[str] = []

    class FakeServer:
        server_port = 0

        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        def serve_forever(self) -> None:
            return None

        def drain(self, timeout: float) -> int:
            calls.append("drain")
            raise RuntimeError("simulated drain failure")

        def server_close(self) -> None:
            calls.append("server_close")

        def request_stop(self) -> None:
            calls.append("request_stop")

    monkeypatch.setattr(ops, "_ops_server_type", lambda _host="127.0.0.1": FakeServer)
    monkeypatch.setenv("RECOVERAGE_OPS_TOKEN", secrets.token_hex(20))
    monkeypatch.delenv("RECOVERAGE_OTLP_ENDPOINT", raising=False)
    # ``serve`` attaches its ops handler to ``recoverage`` and stops
    # propagation, so pytest's root-only capture handler never sees the
    # shutdown line; attach caplog's handler to that logger for the run
    # (after attach, by wrapping the fake's serve_forever) instead.
    _real_attach = ops._attach_ops_log_handler

    def _attach_then_capture() -> Any:
        log, handler = _real_attach()
        log.addHandler(caplog.handler)
        return log, handler

    monkeypatch.setattr(ops, "_attach_ops_log_handler", _attach_then_capture)
    with caplog.at_level(logging.WARNING, logger="recoverage"):
        result = CliRunner().invoke(
            ops.app,
            [
                "serve",
                "--port",
                "0",
                "--workspace",
                str(workspace),
                "--filestore",
                str(store),
            ],
        )
        # Detach restores propagate/level but not foreign handlers added
        # after attach; remove caplog's so the logger is left clean.
        logging.getLogger("recoverage").removeHandler(caplog.handler)
    assert calls == ["drain", "server_close"], calls
    assert isinstance(result.exception, RuntimeError)
    assert "simulated drain failure" in caplog.text


def test_serve_refuses_a_padded_token(tmp_path: Path) -> None:
    for token in (" " + _VALID_OPS_TOKEN, _VALID_OPS_TOKEN + " ", "t" * 20 + " " + "t" * 19):
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "recoverage",
                "ops",
                "serve",
                "--port",
                "0",
                "--workspace",
                str(tmp_path),
            ],
            env={**os.environ, "RECOVERAGE_OPS_TOKEN": token},
            capture_output=True,
            text=True,
            timeout=START_TIMEOUT,
            check=False,
        )
        assert result.returncode == ops.EXIT_ERROR, result.stderr
        assert "whitespace" in result.stderr, result.stderr


class _Collector:
    """An OTLP/HTTP collector on a free loopback port that keeps every trace export it receives."""

    def __init__(self) -> None:
        received = self.received = []  # type: list[dict[str, Any]]
        arrived = self.arrived = threading.Condition()

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                # The length is peer-supplied arithmetic: `read(-n)` reads to
                # EOF rather than reading nothing, so a negative (or absent,
                # via the KeyError fallback below) length would block this
                # handler on the keep-alive socket and swallow the next
                # request's bytes into this body. A length past the cap
                # likewise waits for a body nobody will finish sending.
                # Refuse both without reading; the exporter sends a
                # well-formed length far under the cap, so a refusal here
                # means the peer, not this collector, is broken.
                try:
                    length = int(self.headers["Content-Length"])
                except KeyError, TypeError, ValueError:
                    length = -1
                if length < 0 or length > 64 * 1024 * 1024:
                    self.send_response(400)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if self.path == "/v1/traces":
                    with arrived:
                        received.append(json.loads(self.rfile.read(length)))
                        arrived.notify_all()
                elif length:
                    self.rfile.read(length)
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

            @override
            def log_message(self, format: str, *args: object) -> None:  # overrides the stdlib name
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(START_TIMEOUT)
        # The join is a bound, not completion: a collector still serving
        # past it must fail here rather than pass later span verdicts.
        assert not self.thread.is_alive(), "collector thread hung past the join bound"

    def wait_for_spans(self, count: int) -> bool:
        """Block until *count* spans arrived, or ``START_TIMEOUT`` passed."""
        with self.arrived:
            return self.arrived.wait_for(lambda: len(self.spans()) >= count, START_TIMEOUT)

    def spans(self) -> list[dict[str, Any]]:
        return [
            span
            for export in self.received
            for resource in export["resourceSpans"]
            for scope in resource["scopeSpans"]
            for span in scope["spans"]
        ]


def _attributes(span: dict[str, Any]) -> dict[str, str]:
    return {item["key"]: next(iter(item["value"].values())) for item in span.get("attributes", [])}


def test_serve_exports_one_server_span_per_post_to_the_collector(tmp_path: Path) -> None:
    workspace, store = tmp_path / "workspace", tmp_path / "store"
    workspace.mkdir()
    store.mkdir()
    request = json.dumps(request_for(workspace / "one", store, "one")).encode()
    token = secrets.token_hex(16)
    trace_id, caller_span = secrets.token_hex(16), secrets.token_hex(8)
    collector = _Collector()
    proc, port = _start(workspace, store, token, {"RECOVERAGE_OTLP_ENDPOINT": collector.url})
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=CALL_TIMEOUT)
        conn.request(
            "POST",
            "/recoverage.coverage_plan",
            request,
            {
                "Content-Type": "application/json",
                "Authorization": f"Bearer {token}",
                "traceparent": f"00-{trace_id}-{caller_span}-01",
            },
        )
        assert conn.getresponse().status == 200
        conn.close()
        assert _post(port, "/recoverage.nope", b"{}", token)[0] == 404
        assert _post(port, "/recoverage.coverage_plan", request, None)[0] == 401
        # Wait for all three spans before the SIGTERM: rebrew's shutdown
        # flush is time-bounded, and a macOS CI run that stopped the server
        # the moment the last reply landed lost the 404 span.
        assert collector.wait_for_spans(3), collector.spans()
    finally:
        proc.terminate()  # SIGTERM drains and flushes the exporter
        try:
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=30)
            raise
        finally:
            assert proc.stdout is not None
            proc.stdout.close()
            collector.close()
    resources = [
        {item["key"]: item["value"]["stringValue"] for item in r["resource"]["attributes"]}
        for export in collector.received
        for r in export["resourceSpans"]
    ]
    # Pin the export set before the per-resource check: `all()` over an
    # empty resources list passes vacuously, so a collector that received
    # nothing would read as proof every span carried this version.
    assert resources, "collector received no resource spans"
    assert {r["service.name"] for r in resources} == {ops.OTEL_SERVICE_NAME}
    assert all(r["service.version"] == __version__ for r in resources)
    by_name: dict[str, list[dict[str, Any]]] = {}
    for span in collector.spans():
        by_name.setdefault(span["name"], []).append(span)
    assert sorted(by_name) == ["POST /recoverage.coverage_plan", "POST /unknown"]
    # A span is named by the op it was sent to, refused or not; a name outside the op set is
    # the bounded "unknown" route.
    by_status = {
        _attributes(s)["http.response.status_code"]: s
        for s in by_name["POST /recoverage.coverage_plan"]
    }
    assert sorted(by_status) == ["200", "401"]
    ok = by_status["200"]
    assert _attributes(ok)["http.response.status_code"] == "200"
    assert ok["kind"] == SPAN_KIND_SERVER
    assert ok["traceId"] == trace_id
    assert ok["parentSpanId"] == caller_span
    assert _attributes(ok)["http.route"] == "/recoverage.coverage_plan"
    assert _attributes(ok)["http.request.method"] == "POST"
    statuses = [_attributes(s)["http.response.status_code"] for s in by_name["POST /unknown"]]
    assert statuses == ["404"]


def test_serve_refuses_an_endpoint_that_is_not_an_http_url(tmp_path: Path) -> None:
    # An unclosed IPv6 bracket makes urlsplit itself raise.
    for endpoint in (
        "collector:4318",
        "ftp://collector",
        "http://user:pw@collector:4318",
        "http://[::1:4318",
    ):
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "recoverage",
                "ops",
                "serve",
                "--port",
                "0",
                "--workspace",
                str(tmp_path),
            ],
            env={
                **os.environ,
                "RECOVERAGE_OPS_TOKEN": _VALID_OPS_TOKEN,
                "RECOVERAGE_OTLP_ENDPOINT": endpoint,
            },
            capture_output=True,
            text=True,
            timeout=START_TIMEOUT,
            check=False,
        )
        assert result.returncode == ops.EXIT_ERROR, result.stderr
        assert "RECOVERAGE_OTLP_ENDPOINT must be an http(s) URL" in result.stderr
        assert "serving recoverage ops" not in result.stdout


def test_serve_refuses_a_plain_http_remote_collector_without_the_opt_in(tmp_path: Path) -> None:
    """Plain http to a remote collector needs REBREW_OTLP_ALLOW_HTTP=1; the refusal names it."""
    env = {
        **os.environ,
        "RECOVERAGE_OPS_TOKEN": _VALID_OPS_TOKEN,
        "RECOVERAGE_OTLP_ENDPOINT": "http://otelcol:4318",
    }
    env.pop("REBREW_OTLP_ALLOW_HTTP", None)
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "recoverage",
            "ops",
            "serve",
            "--port",
            "0",
            "--workspace",
            str(tmp_path),
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=START_TIMEOUT,
        check=False,
    )
    assert result.returncode == ops.EXIT_ERROR, result.stderr
    assert (
        "RECOVERAGE_OTLP_ENDPOINT must use https for a host other than this machine; "
        "plain http needs REBREW_OTLP_ALLOW_HTTP=1"
    ) in result.stderr
    assert "serving recoverage ops" not in result.stdout

    workspace, store = tmp_path / "workspace", tmp_path / "store"
    workspace.mkdir()
    store.mkdir()
    opted_in = {"RECOVERAGE_OTLP_ENDPOINT": "http://otelcol:4318", "REBREW_OTLP_ALLOW_HTTP": "1"}
    proc, _port = _start(workspace, store, secrets.token_hex(16), opted_in)
    proc.terminate()
    try:
        proc.wait(timeout=30)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=30)
        raise
    finally:
        assert proc.stdout is not None
        proc.stdout.close()


def test_serve_names_a_mistyped_http_opt_in_value(tmp_path: Path) -> None:
    """A malformed REBREW_OTLP_ALLOW_HTTP value is reported as malformed, not as missing."""
    env = {
        **os.environ,
        "RECOVERAGE_OPS_TOKEN": _VALID_OPS_TOKEN,
        "RECOVERAGE_OTLP_ENDPOINT": "http://otelcol:4318",
        "REBREW_OTLP_ALLOW_HTTP": "flase",
    }
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "recoverage",
            "ops",
            "serve",
            "--port",
            "0",
            "--workspace",
            str(tmp_path),
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=START_TIMEOUT,
        check=False,
    )
    assert result.returncode == ops.EXIT_ERROR, result.stderr
    assert "REBREW_OTLP_ALLOW_HTTP='flase' is not a boolean" in result.stderr
    assert "plain http needs" not in result.stderr
    assert "serving recoverage ops" not in result.stdout


def test_serve_logs_each_request_and_refusal_in_the_log_format(tmp_path: Path) -> None:
    """The access line, the auth refusal and an op failure reach stderr stamped and leveled."""
    workspace, store = tmp_path / "workspace", tmp_path / "store"
    workspace.mkdir()
    store.mkdir()
    token = secrets.token_hex(16)
    log = tmp_path / "serve.log"
    with log.open("w") as stderr:
        proc, port = _start(workspace, store, token, stderr=stderr)
        try:
            assert _post(port, "/recoverage.nope", b"{}", token)[0] == 404
            assert _post(port, "/recoverage.coverage_plan", b"{}", "x" * 32)[0] == 401
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=30)
                raise
            finally:
                assert proc.stdout is not None
                proc.stdout.close()
    lines = log.read_text().splitlines()
    stamp = r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}[+-]\d{4}"
    # Compiled once, outside the per-line generator: `re.match` on a string
    # pattern goes through the module cache, but the cache key is the pattern
    # text and the f-string rebuilt that text per line — the two-word
    # construction was the work, not the match.
    access = re.compile(rf"{stamp} INFO \[rebrew\.ops\.core\] .* r\d+ unknown 404 ")
    refused = re.compile(
        rf"{stamp} WARNING \[rebrew\.ops\.core\] .*rejected unauthenticated request"
    )
    assert any(access.match(line) for line in lines), lines
    assert any(refused.match(line) for line in lines), lines


def test_ops_log_attach_detach_converges_on_a_second_run() -> None:
    """A second attach/detach leaves the host logger exactly as one run did.

    Attach overrides ``propagate`` and the level; detach must put the
    host's values back. Removing only the handler stranded
    ``propagate=False``, so every later ``recoverage`` line bypassed the
    root handler the host configured and never reached the log again.
    """
    log: logging.Logger = logging.getLogger("recoverage")
    root: logging.Logger = logging.getLogger()
    saved = (log.propagate, log.level, list(log.handlers), root.level)
    # The process state at entry is whatever a previous test left (a
    # subprocess-driven ops serve restores its own logger, an in-process
    # one may not have run yet): start from the pristine host state this
    # test judges the restore against, and put the entry state back after.
    log.propagate = True
    log.level = logging.NOTSET
    for existing in list(log.handlers):
        if existing.get_name() == "recoverage-ops":
            log.removeHandler(existing)
    ops._OPS_LOG_PRIOR.clear()
    witness: list[str] = []

    class _Witness(logging.Handler):
        @override
        def emit(self, record: logging.LogRecord) -> None:
            witness.append(record.getMessage())

    host = _Witness()
    host.setLevel(0)
    root.addHandler(host)
    root.setLevel(0)
    try:
        for _run in range(2):
            ops_log, handler = ops._attach_ops_log_handler()
            assert ops_log.propagate is False
            assert [h.get_name() for h in ops_log.handlers] == ["recoverage-ops"]
            ops._detach_ops_log_handler(ops_log, handler)
            # A repeated detach is a no-op, not a second restore.
            ops._detach_ops_log_handler(ops_log, handler)
            assert ops_log.propagate is True
            assert ops_log.level == logging.NOTSET
            ops_log.info("after-detach")
        assert witness == ["after-detach", "after-detach"]
        # Attach twice without detach (a second ops call in one process):
        # one handler, and detaching the newest still restores once.
        first_log, first_handler = ops._attach_ops_log_handler()
        second_log, second_handler = ops._attach_ops_log_handler()
        assert [h.get_name() for h in second_log.handlers] == ["recoverage-ops"]
        ops._detach_ops_log_handler(second_log, second_handler)
        assert second_log.propagate is True
        assert second_log.level == logging.NOTSET
        # Detaching the replaced handler afterwards peels nothing.
        ops._detach_ops_log_handler(first_log, first_handler)
        assert first_log.propagate is True
        assert first_log.level == logging.NOTSET
    finally:
        root.removeHandler(host)
        log.propagate, log.level, log.handlers, root.level = saved


def _get(port: int, path: str, token: str) -> tuple[int, str, bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=CALL_TIMEOUT)
    conn.request("GET", path, headers={"Authorization": f"Bearer {token}"})
    response = conn.getresponse()
    return response.status, response.getheader("Allow") or "", response.read()


def test_serve_routes_and_meters_recoverage_ops_not_rebrews(tmp_path: Path) -> None:
    """The server knows recoverage's op table: rebrew's ops are not served here."""
    workspace, store = tmp_path / "workspace", tmp_path / "store"
    workspace.mkdir()
    store.mkdir()
    request = json.dumps(request_for(workspace / "one", store, "one")).encode()
    token = secrets.token_hex(16)
    proc, port = _start(workspace, store, token)
    try:
        assert _post(port, "/recoverage.coverage_plan", request, token)[0] == 200
        assert _get(port, "/recoverage.coverage_plan", token)[:2] == (405, "POST")
        assert _get(port, "/rebrew.verify_function", token)[0] == 404
        metrics = _get(port, "/metrics", token)[2].decode()
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=30)
            raise
        finally:
            assert proc.stdout is not None
            proc.stdout.close()
    assert 'op="/recoverage.coverage_plan"} 2' in metrics, metrics
    assert "rebrew.verify_function" not in metrics


@pytest.mark.skipif(
    os.name != "posix" or os.geteuid() == 0, reason="needs a directory mode root ignores"
)
def test_serve_recoverage_dispatch_failure_carries_request_and_trace_ids(
    tmp_path: Path,
) -> None:
    """Recoavrage's dispatch ERROR lines pivot to the span that ran them.

    A POST that fails inside ``dispatch`` (not the transport) logs through
    the ``recoverage`` logger with structured ``log_fields``; ``ops serve``
    must render those on stderr prefixed with the same ``r<N>`` and
    trace_id rebrew's transport stamps, or the metric/span anomaly has no
    log line to land on. A traceparent is sent so the expected trace id is
    known exactly rather than read back from the collector. The failure is
    an unreadable target (the 500 arm of dispatch, which logs; a 4xx logs
    nothing by design).
    """
    workspace, store = tmp_path / "workspace", tmp_path / "store"
    workspace.mkdir()
    store.mkdir()
    token = secrets.token_hex(16)
    trace_id = "a" * 32
    import hashlib

    binary = b"MZ synthetic target\x00" * 8
    project = workspace / "project"
    (project / "src").mkdir(parents=True)
    (project / "FAKEDLL.dll").write_bytes(binary)
    (project / "rebrew-project.toml").write_text(
        "[project]\n"
        'name = "live"\n'
        'default_target = "FAKEDLL"\n'
        'shared_dir = ""\n'
        "[compiler]\n"
        'profile = "msvc-6.0"\n'
        'includes = ""\n'
        'libs = ""\n'
        '[targets."FAKEDLL"]\n'
        'binary = "FAKEDLL.dll"\n'
        'reversed_dir = "src"\n'
        'module = "FAKEDLL"\n'
        'format = "pe"\n',
        encoding="utf-8",
    )
    project.resolve()
    (project / "src").chmod(0)
    proc, port = _start(workspace, store, token)
    try:
        body = json.dumps(
            {
                "project_dir": str(project.resolve()),
                "sha256": hashlib.sha256(binary).hexdigest(),
                "min_coverage": 0,
            }
        ).encode()
        status, reply = _post(
            port,
            "/recoverage.coverage_gate",
            body,
            token,
            headers={"traceparent": f"00-{trace_id}-{'b' * 16}-01"},
        )
        assert status == 500, reply
    finally:
        (project / "src").chmod(0o755)
        proc.terminate()
        try:
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=30)
            raise
        finally:
            assert proc.stdout is not None
            proc.stdout.close()
    captured = (workspace.parent / "ops-serve.stderr").read_text(encoding="utf-8", errors="replace")
    lines = captured.splitlines()
    dispatch_lines = [ln for ln in lines if "recoverage.coverage_gate" in ln and "event=" in ln]
    assert dispatch_lines, captured
    assert any(trace_id in ln for ln in dispatch_lines), dispatch_lines
    assert any(re.search(r"\br\d+\b", ln) for ln in dispatch_lines), dispatch_lines
    assert any("[rid=" in ln for ln in dispatch_lines), dispatch_lines


def test_serve_binds_without_a_reverse_dns_lookup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """HTTPServer.server_bind resolves the bind address with getfqdn; on a
    host whose resolver never answers (macOS runners, mDNS) ops serve hung
    there and never printed its banner. The name is read by nothing."""
    import socket

    from rebrew import ops as rebrew_ops

    def refuse(_name: str = "") -> str:
        raise AssertionError("ops serve resolved its bind address")

    monkeypatch.setattr(socket, "getfqdn", refuse)
    server = ops._ops_server_type()(
        ("127.0.0.1", 0),
        rebrew_ops.WorkerConfig(tmp_path, tmp_path),
        secrets.token_hex(16),
        1,
        frozenset(),
        ops=ops.OPS.keys(),
        answer=lambda _config, _name, _body: (200, b"{}"),
    )
    try:
        assert server.server_port == server.socket.getsockname()[1] > 0
    finally:
        server.server_close()


def test_serve_binds_an_ipv6_loopback(tmp_path: Path) -> None:
    """validate_bind accepts ::1 but HTTPServer is AF_INET-only: binding it
    raised gaierror while the dashboard serve bound the same address."""
    import socket as _socket

    from rebrew import ops as rebrew_ops

    server = ops._ops_server_type("::1")(
        ("::1", 0),
        rebrew_ops.WorkerConfig(tmp_path, tmp_path),
        secrets.token_hex(16),
        1,
        frozenset(),
        ops=ops.OPS.keys(),
        answer=lambda _config, _name, _body: (200, b"{}"),
    )
    try:
        assert server.address_family is _socket.AF_INET6
        assert server.server_port == server.socket.getsockname()[1] > 0
    finally:
        server.server_close()
