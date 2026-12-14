"""The op worker consumes retained, verified inputs, not the live workspace."""

import hashlib
import importlib.util
import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest
from conftest import contract_module_level_gate
from coverage_fixture import coverage_dir
from test_ops import BINARY, SHA256, _contract, _project, _schema_errors

from recoverage import documents, ops

if importlib.util.find_spec("rebrew.coverage.input_contract") is None:
    contract_module_level_gate()


# ops._ON_WINDOWS: rebrew's snapshot confinement refuses the backslash in every Windows path, so
# a test that needs a retained snapshot to be accepted cannot run there. Each marked test is
# named; the tests that never reach the confinement still run on Windows.
retained_unsupported_on_windows = pytest.mark.skipif(
    sys.platform == "win32",
    reason="retained snapshots are not supported on Windows (rebrew refuses backslash paths)",
)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def request_for(root: Path, store: Path, marker: str, extra_files=()) -> dict[str, Any]:
    _project(root)
    source = root / "src" / "marker.c"
    source.write_text(marker)
    (root / "rebrew-functions.toml").write_text("")
    (root / "src/function_structure.json").write_text("[]")
    files = []
    for path in (
        root / "rebrew-project.toml",
        source,
        root / "rebrew-functions.toml",
        root / "src/function_structure.json",
    ):
        data = path.read_bytes()
        key = digest(data)
        (store / key).write_bytes(data)
        files.append(
            {
                "path": path.relative_to(root).as_posix(),
                "digest": key,
                "size": len(data),
                "key": key,
            }
        )
    for path_bytes, data in extra_files:
        key = digest(data)
        (store / key).write_bytes(data)
        files.append(
            {
                "path": os.fsdecode(path_bytes),
                "digest": key,
                "size": len(data),
                "key": key,
            }
        )
    (store / SHA256).write_bytes(BINARY)
    return {
        "project_dir": str(root),
        "sha256": SHA256,
        "files": files,
        "rebrew_target": "FAKEDLL",
        "binary_key": SHA256,
    }


def call(config, op, request):
    status, body = ops.dispatch(config, op, json.dumps(request).encode())
    return status, json.loads(body)


def bound_request(config, request):
    """Model the trusted dispatch envelope; backend custody is tested separately."""
    from rebrew.coverage.input_contract import coverage_input_digest

    status, plan = call(config, "recoverage.coverage_plan", request)
    assert status == 200, plan
    source_paths = set(plan["source_paths"]) | {"rebrew-project.toml"}
    entries = [
        {**row, "origin": "source" if row["path"] in source_paths else "analysis"}
        for row in plan["readset"]
    ]
    envelope = {
        "version": 1,
        "source_revision": digest(b"source revision"),
        "analysis_manifest": digest(b"analysis capture"),
        "generation": "a" * 32,
        "binary_sha256": request["sha256"],
        "target": request["rebrew_target"],
        "verification_digest": digest(b"[]"),
        "readset": entries,
    }
    return {
        **request,
        "coverage_input": envelope,
        "coverage_input_digest": coverage_input_digest(envelope),
        "verification_records": [],
    }


@retained_unsupported_on_windows
@pytest.mark.parametrize(
    ("op", "extra"),
    [
        ("recoverage.coverage_map", {}),
        ("recoverage.coverage_gate", {"min_coverage": 0}),
        ("recoverage.coverage_export", {"format": "json"}),
        ("recoverage.coverage_export", {"format": "decomp.dev"}),
    ],
)
def test_ops_use_project_specific_retained_snapshot(tmp_path, monkeypatch, op, extra):
    workspace = tmp_path / "workspace"
    store = tmp_path / "store"
    workspace.mkdir()
    store.mkdir()
    one = request_for(workspace / "one", store, "one")
    two = request_for(workspace / "two", store, "two")
    snapshots = documents.load_all(coverage_dir(workspace / "one"))
    seen = []

    def load(root, _target, _trusted):
        root = Path(root)
        seen.append((root / "src/marker.c").read_text())
        assert root not in (workspace / "one", workspace / "two")
        return snapshots["FAKEDLL"]

    monkeypatch.setattr(ops, "_trusted_snapshot", load)
    if extra.get("format") == "decomp.dev":
        import rebrew.coverage.report

        def report(cfg, *, trusted):
            assert trusted is not None
            seen.append((cfg.root / "src/marker.c").read_text())
            return {}, {}

        monkeypatch.setattr(rebrew.coverage.report, "decomp_dev_report", report)
    # The live files have changed after publication.
    for root in (workspace / "one", workspace / "two"):
        (root / "src/marker.c").write_text("live")
    config = ops.WorkerConfig(workspace=workspace, filestore=store)
    for request in (one, two):
        status, body = call(config, op, {**bound_request(config, request), **extra})
        assert status == 200, body
    assert seen == ["one", "two"]


@retained_unsupported_on_windows
def test_snapshot_tamper_and_changed_during_operation_are_refused(tmp_path, monkeypatch):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    store = tmp_path / "store"
    store.mkdir()
    req = request_for(workspace / "project", store, "original")
    config = ops.WorkerConfig(workspace=workspace, filestore=store)
    entry = req["files"][1]
    # A stored object that is missing or no longer hashes to its key is the worker's storage,
    # not the request (rebrew.ops.stored_file): 500 engine-error.
    (store / entry["key"]).write_text("tampered")
    status, body = call(config, "recoverage.coverage_map", req)
    assert (status, body["code"]) == (500, "engine-error"), body
    (store / entry["key"]).unlink()
    status, body = call(config, "recoverage.coverage_map", req)
    assert (status, body["code"]) == (500, "engine-error"), body
    (store / entry["key"]).write_text("original")
    assert call(config, "recoverage.coverage_map", {**req, "rebrew_target": "other"})[0] == 400
    (store / SHA256).write_bytes(b"tampered binary")
    status, body = call(config, "recoverage.coverage_map", req)
    assert (status, body["code"]) == (500, "engine-error"), body
    (store / SHA256).write_bytes(BINARY)
    snapshots = documents.load_all(coverage_dir(workspace / "project"))
    req = bound_request(config, req)

    def mutate(root, _target, _trusted):
        (Path(root) / "src/marker.c").write_text("changed")
        return snapshots["FAKEDLL"]

    monkeypatch.setattr(ops, "_trusted_snapshot", mutate)
    assert call(config, "recoverage.coverage_map", req)[0] == 409
    assert (workspace / "project/src/marker.c").read_text() == "original"


@retained_unsupported_on_windows
@pytest.mark.parametrize(
    ("op", "extra"),
    [
        ("recoverage.coverage_map", {}),
        ("recoverage.coverage_gate", {"min_coverage": 0}),
        ("recoverage.coverage_export", {"format": "json"}),
    ],
)
def test_a_retained_source_rebrew_refuses_is_a_422_naming_file_and_line(tmp_path, op, extra):
    """The trusted path answers a `SourceRefusal` as the live path does (D-engines10-720).

    It was 500 `engine-error` with a fixed detail, which the backend served as an outage.
    """
    workspace = tmp_path / "workspace"
    store = tmp_path / "store"
    workspace.mkdir()
    store.mkdir()
    root = workspace / "project"
    request = request_for(root, store, "int f(void) { return 0; }\n/* ORIGIN: GAME */\n")
    # The fixture's empty functions file stops rebrew before it reads a source.
    data = b"format = 3\n"
    (root / "rebrew-functions.toml").write_bytes(data)
    key = digest(data)
    (store / key).write_bytes(data)
    request["files"][2] = {
        "path": "rebrew-functions.toml",
        "digest": key,
        "size": len(data),
        "key": key,
    }
    config = ops.WorkerConfig(workspace=workspace, filestore=store)
    status, body = call(config, op, {**bound_request(config, request), **extra})
    assert (status, body["code"]) == (422, "source-refused"), body
    assert body["detail"].startswith("a source cannot be read for coverage: src/marker.c:2"), body
    assert (body["file"], body["line"]) == ("src/marker.c", 2)
    assert str(workspace) not in body["detail"]


@retained_unsupported_on_windows
def test_windows_refuses_retained_snapshots_and_names_the_platform(tmp_path, monkeypatch):
    monkeypatch.setattr(ops, "_ON_WINDOWS", True)
    workspace = tmp_path / "workspace"
    store = tmp_path / "store"
    workspace.mkdir()
    store.mkdir()
    request = request_for(workspace / "project", store, "retained")
    status, body = call(
        ops.WorkerConfig(workspace=workspace, filestore=store), "recoverage.coverage_map", request
    )
    assert status == 400, body
    assert body["code"] == "invalid-request"
    assert "Windows" in body["detail"]


@retained_unsupported_on_windows
def test_external_inventory_is_refused(tmp_path):
    workspace = tmp_path / "workspace"
    store = tmp_path / "store"
    workspace.mkdir()
    store.mkdir()
    request = request_for(workspace / "project", store, "retained")
    config = Path(request["project_dir"]) / "rebrew-project.toml"
    config.write_text(config.read_text() + f'\ninventory_file = "{tmp_path}/external.json"\n')
    data = config.read_bytes()
    key = digest(data)
    (store / key).write_bytes(data)
    request["files"][0] = {
        "path": "rebrew-project.toml",
        "digest": key,
        "size": len(data),
        "key": key,
    }
    status, body = call(
        ops.WorkerConfig(workspace=workspace, filestore=store), "recoverage.coverage_map", request
    )
    assert status == 400, body
    # The confinement arm, not any 400: a malformed-request refusal (bad
    # digest, unbound envelope) also answers 400 and would pass on status
    # alone while the inventory escape was never checked.
    assert body["code"] == "invalid-request"
    assert body["detail"] == "retained project configuration escapes the snapshot"


def test_real_retained_project_map(tmp_path):
    fixture = next(
        (
            parent / "rebrew-test-projects/bench-rebrew"
            for parent in Path(__file__).resolve().parents
            if (parent / "rebrew-test-projects/bench-rebrew").is_dir()
        ),
        Path(),
    )
    if not (fixture / "original/bench.exe").is_file():
        if fixture != Path():
            # The retained directory is present but its binary is not: a
            # partial fixture. Skipping here would merge the retained-
            # vs-live equality verdict as passed when the comparison
            # never reached its input -- fewer results than cases, judged
            # pass. Refuse loudly. A wholly absent fixture still skips:
            # CI carries none by design, a runner shown to lack the
            # input may skip, and failing there would red every run.
            pytest.fail(
                "retained rebrew-test-projects fixture is incomplete: "
                f"{fixture} has no original/bench.exe; restore the "
                "retained fixture or the retained-vs-live comparison "
                "has not run"
            )
        pytest.skip(
            "retained rebrew-test-projects fixture is unavailable; "
            "clone it beside this tree (a sibling rebrew-test-projects/bench-rebrew) "
            "and re-run, or the retained-vs-live comparison runs nowhere"
        )
    import shutil

    source = tmp_path / "fixture"
    shutil.copytree(fixture, source, ignore=shutil.ignore_patterns(".rebrew", "*.lock"))
    project_config = source / "rebrew-project.toml"
    project_config.write_text(
        project_config.read_text().replace(
            '[targets."bench".crt_sources]\n'
            'MSVCRT = "../../../../zine/tools/MSVC600/VC98/CRT/SRC"\n',
            "",
        )
    )
    fixture = source
    workspace = tmp_path / "workspace"
    store = tmp_path / "store"
    workspace.mkdir()
    store.mkdir()
    files = []
    for path in fixture.rglob("*"):
        if not path.is_file() or path.is_symlink() or path.suffix == ".lock":
            continue
        relative = path.relative_to(fixture)
        if relative.parts[0] not in ("src", "db") and path.name not in (
            "rebrew-project.toml",
            "rebrew-functions.toml",
            "rebrew-data.toml",
        ):
            continue
        data = path.read_bytes()
        if len(data) > 1024 * 1024:
            continue
        key = digest(data)
        (store / key).write_bytes(data)
        files.append({"path": relative.as_posix(), "digest": key, "size": len(data), "key": key})
    # The staging walk admits only src/, db/ and the three named tomls,
    # and drops any file over 1 MiB. A fixture whose inputs all fall
    # outside that filter (or over the cap) staged nothing: judging the
    # retained call on an empty envelope reads a comparison that never
    # reached its input as passed. Refuse a staged set holding no db/
    # document whole, as the partial-fixture arm above refuses a
    # missing binary.
    assert any(isinstance(p := file["path"], str) and p.startswith("db/") for file in files), (
        "retained fixture staged no db/ coverage document; "
        "the retained-vs-live comparison has not run"
    )
    binary = (fixture / "original/bench.exe").read_bytes()
    binary_sha = digest(binary)
    (store / binary_sha).write_bytes(binary)
    request = {
        "project_dir": str(workspace / "unused"),
        "sha256": binary_sha,
        "files": files,
        "rebrew_target": "bench",
        "binary_key": binary_sha,
    }
    config = ops.WorkerConfig(workspace=workspace, filestore=store)
    request = bound_request(config, request)
    status, body = call(config, "recoverage.coverage_map", request)
    assert status == 200, body
    assert body["sections"]
    assert any(section["cells"] for section in body["sections"].values())

    from rebrew.workspace.status import TrustedCoverage

    live = ops.coverage_map(
        ops.WorkerConfig(),
        ops.MapRequest(project_dir=str(fixture), sha256=binary_sha),
        TrustedCoverage(()),
    )
    assert body["stats"] == live["stats"]
    assert body["sections"] == live["sections"]
    assert body["stats"]["by_status"].get("EXACT", 0) == 0
    assert body["stats"]["coverage_metric"] == "identified"
    section = body["stats"]["sections"][".text"]
    assert section["verified_bytes"] == 0 and section["verified_pct"] == 0
    gate_base = {**request, "min_coverage": 1, "section": ".text"}
    identified_status, identified = call(config, "recoverage.coverage_gate", gate_base)
    assert (
        identified_status == 200 and identified["metric"] == "identified" and identified["passed"]
    )
    verified_status, verified = call(
        config, "recoverage.coverage_gate", {**gate_base, "metric": "verified"}
    )
    assert verified_status == 200 and verified["metric"] == "verified" and not verified["passed"]
    assert verified["results"][0]["verified_bytes"] == 0
    assert verified["results"][0]["coverage_pct"] == verified["results"][0]["verified_pct"] == 0
    export_status, exported = call(
        config, "recoverage.coverage_export", {**request, "format": "json"}
    )
    assert export_status == 200
    assert json.loads(exported["body"])["items"][0]["sections"] == body["stats"]["sections"]
    csv_status, csv = call(config, "recoverage.coverage_export", {**request, "format": "csv"})
    assert csv_status == 200 and "coverage_metric,verified_bytes,verified_pct" in csv["body"]
    md_status, md = call(config, "recoverage.coverage_export", {**request, "format": "md"})
    assert md_status == 200 and "Verified bytes | Verified %" in md["body"]
    assert "Identified coverage" in md["body"]
    table_lines = [line for line in md["body"].splitlines() if line.startswith("|")]
    assert table_lines and len({len(line.split("|")) for line in table_lines}) == 1
    untrusted = ops.coverage_map(
        ops.WorkerConfig(), ops.MapRequest(project_dir=str(fixture), sha256=binary_sha)
    )
    assert untrusted["stats"]["by_status"].get("EXACT", 0) > 0


@retained_unsupported_on_windows
def test_coverage_plan_reports_staged_readset_and_absences(tmp_path):
    workspace = tmp_path / "workspace"
    store = tmp_path / "store"
    workspace.mkdir()
    store.mkdir()
    request = request_for(workspace / "project", store, "retained")
    other = request_for(workspace / "other", store, "different")
    config = ops.WorkerConfig(workspace=workspace, filestore=store)
    (workspace / "project/src/marker.c").write_text("live modified")
    status, body = call(config, "recoverage.coverage_plan", request)
    assert status == 200, body
    plan_reply = _contract()["ops"]["recoverage.coverage_plan"]["response"]
    assert _schema_errors(body, plan_reply) == []
    assert body["source_paths"] == ["src/marker.c"]
    assert body["config"]["target"] == "FAKEDLL"
    assert body["config"]["binary"] == "FAKEDLL.dll"
    assert body["config"]["reversed_dir"] == "src"
    assert body["config"]["inventory"] == "src/function_structure.json"
    rows = {row["path"]: row for row in body["readset"]}
    assert rows["rebrew-project.toml"]["present"]
    assert rows["FAKEDLL.dll"]["digest"] == SHA256
    assert rows["src/marker.c"]["digest"] == digest(b"retained")
    other_status, other_body = call(config, "recoverage.coverage_plan", other)
    assert other_status == 200, other_body
    other_rows = {row["path"]: row for row in other_body["readset"]}
    assert other_rows["FAKEDLL.dll"]["digest"] == SHA256
    assert other_rows["src/marker.c"]["digest"] == digest(b"different")
    assert any(
        not row["present"] and not row["digest"] and row["size"] == 0 for row in rows.values()
    )
    assert [row["path"] for row in body["readset"]] == sorted(rows)
    assert (
        call(
            config,
            "recoverage.coverage_plan",
            {"project_dir": str(workspace / "project"), "sha256": SHA256},
        )[0]
        == 400
    )


@retained_unsupported_on_windows
@pytest.mark.skipif(
    sys.platform == "darwin",
    reason="macOS filesystems refuse a name that is not UTF-8 (EILSEQ)",
)
def test_coverage_plan_sorts_a_non_utf8_source_name(tmp_path):
    """A source name outside UTF-8 sorts by its bytes, never raises.

    The walk hands names back ``surrogateescape``-decoded; the plan's
    strict ``encode("utf-8")`` sort key raised ``UnicodeEncodeError``
    on the first such file (a legal ext4 name) and took the whole plan
    down.  The key now encodes with the same error handler that decoded
    the name, so valid UTF-8 sorts byte-identically and the stray byte
    sorts by its own value.  The stray is staged like every other
    source: a live-tree file the plan never lists cannot crash it.
    """
    workspace = tmp_path / "workspace"
    store = tmp_path / "store"
    workspace.mkdir()
    store.mkdir()
    stray = workspace / "project" / "src" / os.fsdecode(b"bad\xff.c")
    stray.parent.mkdir(parents=True)
    stray.write_text("stray")
    request = request_for(
        workspace / "project",
        store,
        "retained",
        extra_files=[(os.fsencode("src/bad\xff.c"), b"stray")],
    )
    config = ops.WorkerConfig(workspace=workspace, filestore=store)
    status, body = call(config, "recoverage.coverage_plan", request)
    assert status == 200, body
    assert body["source_paths"] == sorted(
        body["source_paths"], key=lambda path: path.encode("utf-8", "surrogateescape")
    )
    # The wire is JSON, where the name's undecodable byte rides as a
    # ``\udcff`` escape and the test client's parser takes it as the
    # latin-1 spelling of the byte.  What the plan owns is the sort:
    # it answered instead of raising, and the byte ordered the path.
    assert body["source_paths"][0] == "src/bad\u00ff.c"


@retained_unsupported_on_windows
def test_coverage_plan_shared_dir_is_listed_once_and_in_full(tmp_path):
    """The one-walk plan lists shared sources, whichever way ``shared_dir`` sits.

    ``coverage_plan`` reuses one ``scan_files`` walk for the source and header
    passes, with a second walk only when the shared tree is a different
    directory. Both shapes must list every source and header exactly once:
    a shared directory distinct from ``reversed_dir``, and one equal to it
    (where listing it twice would double-count, and listing the union once
    is the whole point of the reuse). A regression that dropped the shared
    walk, or counted the shared tree twice on the equal shape, passed every
    other plan test, which all stage ``shared_dir = ""``.
    """
    for shared_rel, extra, expected in (
        (
            "shared",
            {"shared/common.c": "common", "shared/common.h": "header"},
            ["shared/common.c", "shared/common.h", "src/marker.c"],
        ),
        ("src", {"src/extra.c": "extra"}, ["src/extra.c", "src/marker.c"]),
    ):
        workspace = tmp_path / f"ws-{shared_rel.replace('/', '-')}"
        store = tmp_path / f"store-{shared_rel.replace('/', '-')}"
        workspace.mkdir(parents=True)
        store.mkdir(parents=True)
        project = workspace / "project"
        request = request_for(project, store, "retained")
        # Point the staged config at the shared tree under test and stage it.
        config_text = (
            (project / "rebrew-project.toml")
            .read_text()
            .replace('shared_dir = ""', f'shared_dir = "{shared_rel}"')
        )
        (project / "rebrew-project.toml").write_text(config_text)
        request["files"] = [
            file for file in request["files"] if file["path"] != "rebrew-project.toml"
        ]
        data = config_text.encode()
        key = digest(data)
        (store / key).write_bytes(data)
        request["files"].append(
            {"path": "rebrew-project.toml", "digest": key, "size": len(data), "key": key}
        )
        for rel, content in extra.items():
            target = project / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content)
            payload = content.encode()
            payload_key = digest(payload)
            (store / payload_key).write_bytes(payload)
            request["files"].append(
                {
                    "path": rel,
                    "digest": payload_key,
                    "size": len(payload),
                    "key": payload_key,
                }
            )
        config = ops.WorkerConfig(workspace=workspace, filestore=store)
        status, body = call(config, "recoverage.coverage_plan", request)
        assert status == 200, body
        assert body["source_paths"] == expected, body["source_paths"]


@retained_unsupported_on_windows
def test_retained_scoring_requires_bound_envelope(tmp_path):
    from rebrew.coverage.input_contract import coverage_input_digest

    workspace, store = tmp_path / "workspace", tmp_path / "store"
    workspace.mkdir()
    store.mkdir()
    request = request_for(workspace / "project", store, "source")
    config = ops.WorkerConfig(workspace=workspace, filestore=store)
    status, body = call(config, "recoverage.coverage_map", request)
    assert status == 409 and body["error"] == "coverage-input-invalid"
    partial = {**request, "coverage_input_digest": "a" * 64}
    assert call(config, "recoverage.coverage_map", partial)[0] == 409
    bound = bound_request(config, request)
    without_records = {key: val for key, val in bound.items() if key != "verification_records"}
    assert call(config, "recoverage.coverage_map", without_records)[0] == 409
    empty = {"project_dir": request["project_dir"], "sha256": SHA256, "coverage_input": {}}
    assert call(config, "recoverage.coverage_map", empty)[0] != 200
    changed = {**bound["coverage_input"], "binary_sha256": "a" * 64}
    assert (
        call(
            config,
            "recoverage.coverage_map",
            {
                **bound,
                "coverage_input": changed,
                "coverage_input_digest": coverage_input_digest(changed),
            },
        )[0]
        == 409
    )
    assert (
        call(config, "recoverage.coverage_map", {**bound, "coverage_input_digest": "b" * 64})[0]
        == 409
    )


#: The function row of the recorded EXACT comparison, as ``rebrew-functions.toml`` holds it.
SAMPLE_METADATA = (
    b'format = 3\n["SAMPLE.0x00401120"]\nsize = 4\nstatus = "STUB"\n'
    b'file = "src/add.c"\nsymbol = "add"\nkind = "FUNCTION"\nname = "add"\n'
)


def recorded_sample(root, backend):
    """Write the recorded EXACT comparison's project to *root*, its function metadata in *backend*.

    Returns the comparison outcome, the target binary and the project files a
    retained request stages. A SQLite project is made by Rebrew's reviewed
    migration, the import a fresh Rebrew analysis runs (preview, then migrate
    with the preview's digest); its ``rebrew-functions.toml`` is then removed,
    so the database is the only registry left to read.
    """
    from rebrew.config import load_config
    from rebrew.metadata_transfer import migrate_metadata

    fixtures = Path(__file__).parent / "fixtures/coverage"
    recorded = json.loads((fixtures / "worker-comparisons.json").read_text())
    item = next(value for value in recorded["outcomes"] if value["result"]["status"] == "EXACT")
    binary = (fixtures / "comparison-reference.elf").read_bytes()
    assert digest(binary) == recorded["binary_sha256"]
    staged = {
        "rebrew-project.toml": (
            b'[project]\nname="candidate"\ndefault_target="sample"\nshared_dir=""\n'
            b'[targets.sample]\nbinary="original/sample"\nformat="elf"\narch="x86_64"\n'
            b'reversed_dir="src"\nmodule="SAMPLE"\n[compiler]\nprofile="gcc-14.2.0"\n'
            b'cflags="-O2"\nbase_cflags="-c"\n'
        ),
        "src/add.c": item["candidate"].encode(),
        "src/function_structure.json": json.dumps(
            [{"va": 0x401120, "size": 4, "name": "add"}]
        ).encode(),
        "rebrew-functions.toml": SAMPLE_METADATA,
    }
    for path, data in {**staged, "original/sample": binary}.items():
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_bytes(data)
    if backend == "sqlite":
        cfg = load_config(root, target="sample")
        preview = migrate_metadata(cfg, "sqlite", dry_run=True)
        migrate_metadata(cfg, "sqlite", expected_digest=preview["input_digest"])
        (root / "rebrew-functions.toml").unlink()
        del staged["rebrew-functions.toml"]
        for path in ("rebrew-project.toml", "rebrew-metadata.sqlite3"):
            staged[path] = (root / path).read_bytes()
        assert b'backend = "sqlite"' in staged["rebrew-project.toml"]
    return item, binary, staged


@retained_unsupported_on_windows
@pytest.mark.parametrize("backend", ["toml", "sqlite"])
def test_recorded_real_exact_result_passes_verified_gate(tmp_path, backend):
    from rebrew.coverage.input_contract import coverage_input_digest, verification_records_digest

    workspace, store = tmp_path / "workspace", tmp_path / "store"
    workspace.mkdir()
    store.mkdir()
    item, binary, staged = recorded_sample(tmp_path / "producer", backend)
    source = staged["src/add.c"]
    entries = []
    for path, data in staged.items():
        key = digest(data)
        (store / key).write_bytes(data)
        entries.append({"path": path, "digest": key, "size": len(data), "key": key})
    binary_sha = digest(binary)
    (store / binary_sha).write_bytes(binary)
    request = {
        "project_dir": str(workspace / "unused"),
        "sha256": binary_sha,
        "files": entries,
        "rebrew_target": "sample",
        "binary_key": binary_sha,
    }
    worker = ops.WorkerConfig(workspace=workspace, filestore=store)
    request = bound_request(worker, request)
    present = {row["path"] for row in request["coverage_input"]["readset"] if row["present"]}
    assert set(staged) <= present
    result = item["result"]
    encoded = json.dumps(result, sort_keys=True, separators=(",", ":")).encode()
    record = {
        "verification_id": "actual-worker-result",
        "source": result["source"],
        "source_sha256": digest(source),
        "va": int(result["va"], 0),
        "size": result["size"],
        "status": result["status"],
        "match_count": result["match_count"],
        "total": result["total"],
        "obj_size": result["obj_size"],
        "reloc_count": result["reloc_count"],
        "result_digest": digest(encoded),
    }
    envelope = {
        **request["coverage_input"],
        "verification_digest": verification_records_digest([record]),
    }
    request = {
        **request,
        "coverage_input": envelope,
        "coverage_input_digest": coverage_input_digest(envelope),
        "verification_records": [record],
    }
    status, body = call(worker, "recoverage.coverage_map", request)
    assert status == 200, body
    assert body["stats"]["by_status"].get("EXACT") == 1
    assert body["stats"]["sections"][".text"]["verified_bytes"] == 4
    status, gate = call(
        worker,
        "recoverage.coverage_gate",
        {**request, "min_coverage": 0.01, "section": ".text", "metric": "verified"},
    )
    assert status == 200 and gate["passed"] and gate["metric"] == "verified"
    assert gate["results"][0]["verified_bytes"] == 4
    assert gate["results"][0]["coverage_pct"] == gate["results"][0]["verified_pct"] > 0
    status, report = call(worker, "recoverage.coverage_export", {**request, "format": "decomp.dev"})
    assert status == 200, report
    assert json.loads(report["body"])["measures"]["matched_code"] == 4
    # A staged copy of the registry the config does not read would never be read: refused.
    ignored = {"toml": "rebrew-metadata.sqlite3", "sqlite": "rebrew-functions.toml"}[backend]
    key = digest(SAMPLE_METADATA)
    (store / key).write_bytes(SAMPLE_METADATA)
    stray = {"path": ignored, "digest": key, "size": len(SAMPLE_METADATA), "key": key}
    status, body = call(worker, "recoverage.coverage_map", {**request, "files": [*entries, stray]})
    assert status == 400, body
    assert body["code"] == "invalid-request"
    assert ignored in body["detail"]


def test_resolve_target_does_not_rehash_an_unchanged_binary(tmp_path: Path) -> None:
    """A second resolve of an unchanged binary costs a stat, not a re-read.

    The backend resolves a target by sha256 on every op call, and
    ``_resolve_target`` walks every target's binary before the match:
    without the stamp memo each call re-hashed the whole project.  The
    memo is keyed on the binary's stat stamp, so an unchanged binary is
    served from it and a rewritten one -- stamp moved -- is re-hashed
    and resolves under its new digest, never the old.
    """
    root = tmp_path
    (root / "a.bin").write_bytes(BINARY)
    (root / "b.bin").write_bytes(b"other binary contents")
    (root / "rebrew-project.toml").write_text(
        "[project]\n"
        'name = "live"\n'
        'default_target = "FAKEDLL"\n'
        'shared_dir = ""\n'
        "[compiler]\n"
        'profile = "msvc-6.0"\n'
        'includes = ""\n'
        'libs = ""\n'
        "[targets.FAKEDLL]\n"
        'binary = "a.bin"\n'
        'reversed_dir = "src"\n'
        'module = "FAKEDLL"\n'
        'format = "pe"\n'
        "[targets.OTHER]\n"
        'binary = "b.bin"\n'
        'reversed_dir = "src"\n'
        'module = "OTHER"\n'
        'format = "pe"\n',
        encoding="utf-8",
    )
    # An earlier test's entry for the same bytes would satisfy the memo
    # check below even when this resolve memoized nothing.
    with ops._FILE_HASH_LOCK:
        ops._FILE_HASHES.clear()
    assert ops._resolve_target(root, SHA256) == "FAKEDLL"
    with ops._FILE_HASH_LOCK:
        stamped = dict(ops._FILE_HASHES)
    assert SHA256 in stamped.values()

    # Count real hashing work at the hashlib seam: patching
    # _file_sha256 itself would replace the memoizing function, so the
    # probe counts digest constructions instead.  A warm resolve
    # constructs none -- it answers from the stamp memo on a stat.
    real_sha256 = ops.hashlib.sha256
    constructed: list[int] = []

    def counting_sha256(data: bytes = b"", **kwargs: Any) -> Any:
        constructed.append(len(data))
        return real_sha256(data, **kwargs)

    try:
        ops.hashlib.sha256 = counting_sha256  # ty: ignore[invalid-assignment]
        assert ops._resolve_target(root, SHA256) == "FAKEDLL"
    finally:
        ops.hashlib.sha256 = real_sha256  # type: ignore[misc]
    # read_config hashes the project TOML on every resolve; the binaries
    # must not appear.  Exact, not "no binary size present": an empty list
    # (the probe saw no work at all) or any wrong-sized construction also
    # satisfied the disjunction, so a resolve that stopped hashing the
    # config, or started hashing something else, passed this gate.
    assert constructed == [len((root / "rebrew-project.toml").read_bytes())], (
        f"an unchanged binary was re-hashed on the second resolve: {constructed}"
    )
    (root / "a.bin").write_bytes(b"rewritten binary contents")
    new_sha = digest(b"rewritten binary contents")
    assert ops._resolve_target(root, new_sha) == "FAKEDLL"
    with pytest.raises(ops.NotFoundError):
        ops._resolve_target(root, digest(b"never written"))


def test_file_sha256_never_serves_one_device_digest_for_another(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two binaries sharing inode/size/timestamps on different devices hash apart.

    Inode numbers are per-device: a stamp of ``(mtime_ns, size, ino,
    ctime_ns)`` alone collides for a binary on one mount and an
    unrelated binary on another that happens to carry the same inode,
    size and timestamps, and ``_resolve_target`` then compares the
    first binary's digest for the second -- refusing the right target
    or resolving the wrong one. The stamp carries ``st_dev`` so the
    memo key names the file, not just its shape. ``Path.stat`` is
    stubbed to the colliding shape: two real devices cannot be
    fabricated in one tmp dir, and the stub is exactly the stat pair
    two mounts can return.
    """
    first = tmp_path / "a.bin"
    second = tmp_path / "b.bin"
    first.write_bytes(b"AAAA")
    second.write_bytes(b"BBBB")

    class _Stamp:
        def __init__(self, dev: int) -> None:
            self.st_dev = dev
            self.st_ino = 42
            self.st_size = 4
            self.st_mtime_ns = 100
            self.st_ctime_ns = 200
            self.st_birthtime_ns = 200

    real_stat = Path.stat

    def colliding_stat(self: Path, *args: Any, **kwargs: Any) -> Any:
        if self == first:
            return _Stamp(dev=1)
        if self == second:
            return _Stamp(dev=2)
        return real_stat(self, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", colliding_stat)
    with ops._FILE_HASH_LOCK:
        ops._FILE_HASHES.clear()
    try:
        assert ops._file_sha256(first) == digest(b"AAAA")
        assert ops._file_sha256(second) == digest(b"BBBB")
    finally:
        with ops._FILE_HASH_LOCK:
            ops._FILE_HASHES.clear()


def test_file_sha256_never_serves_one_windows_digest_for_another(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Where st_ino is 0 (Windows stat), equal stamps for two binaries collide.

    ``_paths.stat_identity`` falls back to the path spelling there; the
    ops stamp must take the same arm, or ``_file_sha256`` serves one
    binary's digest for another sharing dev/size/timestamps -- the
    wrong-target verdict the hash exists to refuse.
    """
    first = tmp_path / "a.bin"
    second = tmp_path / "b.bin"
    first.write_bytes(b"AAAA")
    second.write_bytes(b"BBBB")

    class _Stamp:
        st_dev = 1
        st_ino = 0
        st_size = 4
        st_mtime_ns = 100
        st_ctime_ns = 200
        st_birthtime_ns = 200

    real_stat = Path.stat

    def colliding_stat(self: Path, *args: Any, **kwargs: Any) -> Any:
        if self in (first, second):
            return _Stamp()
        return real_stat(self, *args, **kwargs)

    # The stamp itself must name the path where no inode is reported:
    # equal path stamps were the collision, whatever the memo then does.
    assert ops._stat_stamp(_Stamp(), str(first)) != ops._stat_stamp(_Stamp(), str(second))
    assert ops._stat_stamp(_Stamp(), str(first)) == ops._stat_stamp(_Stamp(), str(first))
    monkeypatch.setattr(Path, "stat", colliding_stat)
    with ops._FILE_HASH_LOCK:
        ops._FILE_HASHES.clear()
    try:
        assert ops._file_sha256(first) == digest(b"AAAA")
        assert ops._file_sha256(second) == digest(b"BBBB")
    finally:
        with ops._FILE_HASH_LOCK:
            ops._FILE_HASHES.clear()


def test_file_sha256_memoizes_when_windows_path_and_handle_ctime_differ(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Windows path stat and fstat give different st_ctime_ns for one file.

    The path stat reports creation time there and ``fstat`` change time,
    while both report the same ``st_birthtime_ns``.  A stamp built on
    ``st_ctime_ns`` never matched across the two, so the digest was never
    memoized and every resolve re-hashed the binary.  The stats are stubbed
    to the shape a windows-2025 runner returned, so every OS runs the case.
    """
    binary = tmp_path / "a.bin"
    binary.write_bytes(b"AAAA")
    expected = digest(b"AAAA")

    class _WindowsStat:
        def __init__(self, ctime: int) -> None:
            self.st_dev = 7
            self.st_ino = 99
            self.st_size = 4
            self.st_mtime_ns = 300
            self.st_ctime_ns = ctime
            self.st_birthtime_ns = 100

    real_stat = Path.stat
    real_fstat = os.fstat

    def path_stat(self: Path, *args: Any, **kwargs: Any) -> Any:
        return _WindowsStat(ctime=100) if self == binary else real_stat(self, *args, **kwargs)

    monkeypatch.setattr(ops, "_ON_WINDOWS", True)
    monkeypatch.setattr(Path, "stat", path_stat)
    monkeypatch.setattr(os, "fstat", lambda fd: _WindowsStat(ctime=300))
    with ops._FILE_HASH_LOCK:
        ops._FILE_HASHES.clear()
    try:
        assert ops._file_sha256(binary) == expected
        monkeypatch.setattr(os, "fstat", real_fstat)
        constructed: list[int] = []
        real_sha256 = ops.hashlib.sha256

        def counting_sha256(data: bytes = b"", **kwargs: Any) -> Any:
            constructed.append(len(data))
            return real_sha256(data, **kwargs)

        monkeypatch.setattr(ops.hashlib, "sha256", counting_sha256)
        assert ops._file_sha256(binary) == expected
        assert constructed == []
    finally:
        with ops._FILE_HASH_LOCK:
            ops._FILE_HASHES.clear()


def test_wire_bytes_plain_request_is_c_encoded_not_hand_walked() -> None:
    """A Decimal-free request takes the C encoder, identical bytes.

    The hand encoder's per-node Python calls made a plain request
    several times slower than ``json.dumps``; the fallback now runs
    only when the C pass refuses a Decimal, so a wire-shaped request
    (json.loads output: floats, never Decimals) keeps the C spelling
    byte for byte, and a Decimal request still spells its exact digits
    through the fallback -- including an int key the C pass would
    have coerced, which the fallback must not turn into a refusal.
    """
    plain: dict[str, Any] = {
        "project_dir": "/p",
        "sha256": "a" * 64,
        "nested": [{"k": i, "v": 1.5} for i in range(200)],
    }
    # Byte equality alone cannot judge which encoder ran: the hand
    # walk spells the same bytes (verified against json.dumps on this
    # shape), so a _request_wire_bytes that always hand-walked passed
    # every assertion below while reinstating the per-node cost this
    # test exists to refuse. Count the fallback's entries: a plain
    # request must enter it zero times, a Decimal one must -- the
    # work counter is the verdict, the bytes are its witness.
    from decimal import Decimal

    hand_walks: list[int] = []
    real_encode = ops.encode_wire_value

    def counting_encode(value: Any) -> str:
        hand_walks.append(1)
        return real_encode(value)

    try:
        ops.encode_wire_value = counting_encode  # ty: ignore[invalid-assignment]
        assert ops._request_wire_bytes(plain) == json.dumps(plain, allow_nan=False).encode("utf-8")
        assert hand_walks == [], (
            f"a Decimal-free request entered the hand encoder {len(hand_walks)} time(s); "
            "the bytes match either way, so only the walk count refuses the slow path"
        )
        assert ops._request_wire_bytes({"min_coverage": Decimal("57.5")}) == (
            b'{"min_coverage": 57.5}'
        )
        assert hand_walks, "a Decimal request never entered the hand encoder; the probe saw no work"
    finally:
        ops.encode_wire_value = real_encode  # type: ignore[misc]
    assert ops._request_wire_bytes({"min_coverage": Decimal("57.500000000000000001")}) == (
        b'{"min_coverage": 57.500000000000000001}'
    )
    assert ops._request_wire_bytes({1: Decimal(2)}) == b'{"1": 2}'  # ty: ignore[invalid-argument-type]
    # A threshold whose exponent is huge spells in exponent form: the
    # fixed-point spelling of ``1e-999999`` is a million characters (and
    # of ``1e999999`` a billion) from a twelve-byte value, so the exact
    # digits spell as ``1e-999999`` instead -- the identical number to
    # every JSON reader, at request size.
    for extreme in (Decimal("1e-999999"), Decimal("1e999999")):
        wire = ops._request_wire_bytes({"min_coverage": extreme})
        assert len(wire) < 100, wire
        assert json.loads(wire, parse_float=Decimal) == {"min_coverage": extreme}, wire
    # Every non-string key lane the C pass coerces must spell as stdlib
    # spells it, and the bytes must parse back: a bare ``2.5`` or
    # ``"True"`` key is not JSON a peer can read, however exact the digits.
    for request, spelled in [
        ({2.5: Decimal(3)}, b'{"2.5": 3}'),
        ({True: Decimal(4)}, b'{"true": 4}'),
        ({False: Decimal(4)}, b'{"false": 4}'),
        ({None: Decimal(5)}, b'{"null": 5}'),
        ({"v": (Decimal(1), Decimal(2))}, b'{"v": [1, 2]}'),
    ]:
        wire = ops._request_wire_bytes(request)  # ty: ignore[invalid-argument-type]
        assert wire == spelled, f"{request!r} spelled {wire!r}, want {spelled!r}"
        assert json.loads(wire, parse_float=Decimal), wire


def test_verified_bytes_are_clipped_to_authenticated_extents():
    from types import SimpleNamespace

    from rebrew.workspace.status import TrustedCoverage, TrustedVerification

    section = SimpleNamespace(
        va=0x1000,
        cells=(
            SimpleNamespace(start=0, end=12, state="exact"),
            SimpleNamespace(start=12, end=16, state="unknown"),
        ),
    )
    trusted = TrustedCoverage((TrustedVerification("src/a.c", 0x1000, 4, "EXACT", 4),))
    assert ops._verified_section_bytes(section, trusted) == 4
    assert ops._verified_section_bytes(section, TrustedCoverage(())) == 0
    assert ops._verified_section_bytes(SimpleNamespace(va=None, cells=section.cells), trusted) == 0


def test_dispatch_json_spells_a_decimal_threshold_exactly() -> None:
    """An in-process ``Decimal`` threshold keeps its digits, and a
    non-finite one is a refusal, never an exception or a float collapse.

    ``dispatch_json`` spells the request as wire JSON; ``json.dumps``
    cannot spell a ``Decimal`` at all, and spelling it through
    ``float`` would decide the gate on ``57.5`` where the caller typed
    ``57.500000000000000001`` — the exact mis-decision the wire parse
    (``parse_float=Decimal``) exists to prevent.
    """
    from decimal import Decimal

    from recoverage.ops import _request_wire_bytes, dispatch_json

    wire = _request_wire_bytes({"min_coverage": Decimal("57.500000000000000001")})
    assert wire == b'{"min_coverage": 57.500000000000000001}'
    # A non-finite Decimal, a non-finite float and an unserializable
    # value all answer the malformed-request refusal dict-in/dict-out,
    # instead of raising TypeError/ValueError out of the encoder.
    for bad in (Decimal("NaN"), Decimal("Infinity"), float("inf"), float("nan")):
        status, body = dispatch_json(
            ops.WorkerConfig(),
            "recoverage.coverage_gate",
            {"project_dir": "/tmp", "sha256": SHA256, "min_coverage": bad},
        )
        assert status == 400, (bad, body)
        assert body["code"] == "invalid-request"
    status, body = dispatch_json(ops.WorkerConfig(), "recoverage.coverage_gate", {"x": object()})
    assert status == 400 and body["code"] == "invalid-request"


def test_gate_reply_echoes_the_deciding_threshold_exactly(tmp_path: Path) -> None:
    """The reply's ``min_coverage`` is the threshold the verdict used.

    Spelling it through ``float`` collapsed ``57.500000000000000001`` to
    ``57.5`` in the echo, so a reader recomputing the verdict from the
    echoed number reached the opposite verdict.  The wire body carries
    the exact digits on both sides: request in, reply out.
    """
    root = tmp_path / "project"
    _project(root)
    wire = (
        b'{"project_dir": '
        + json.dumps(str(root)).encode("utf-8")
        + b', "sha256": "'
        + SHA256.encode("ascii")
        + b'", "min_coverage": 57.500000000000000001}'
    )
    status, body = ops.dispatch(ops.WorkerConfig(), "recoverage.coverage_gate", wire)
    assert status == 200, body
    assert b'"min_coverage": 57.500000000000000001' in body, body
    parsed = json.loads(body)
    assert parsed["min_coverage"] == 57.5  # a float reader still gets a number
    assert parsed["passed"] is False


def test_cli_check_document_echoes_the_deciding_threshold_exactly() -> None:
    """``check --json`` spells its deciding threshold with its own digits.

    The gate compares the exact ``Decimal``; echoing it through
    ``float`` in the JSON document collapsed it to a different number,
    so the document a reader recomputed from disagreed with the
    verdict line beside it.
    """
    from decimal import Decimal

    from recoverage.cli import _dumps

    spelled = _dumps(
        {"passed": False, "min_coverage": Decimal("57.500000000000000001"), "results": []}
    )
    assert "57.500000000000000001" in spelled, spelled
    assert json.loads(spelled)["min_coverage"] == 57.5


def test_a_binary_swapped_after_resolution_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A rebuild landing between sha resolution and the snapshot load must not
    pair the requested digest's verdict with the next build's coverage.

    Resolution hashes the binary answering the requested ``sha256``; the
    snapshot load that follows reads the resolved name from the project as
    it now stands. Swapping the binary in that window (a concurrent rebuild)
    makes the loaded snapshot describe a different binary than the digest
    asked for, so the load re-verifies the digest and refuses.
    """
    root = _project(tmp_path)
    # Pin the loaded snapshot so the only refusal left is the digest recheck:
    # a real load of the swapped toy binary fails in rebrew's layout probe first.
    loaded = documents.load_all(coverage_dir(root))
    monkeypatch.setattr(documents, "snapshot_set", lambda _source: (loaded, (), ()))
    assert ops._resolve_target(root, SHA256) == "FAKEDLL"
    (root / "FAKEDLL.dll").write_bytes(b"MZ rebuilt different bytes, longer than before")
    with pytest.raises(ops.NotFoundError) as caught:
        ops._target_snapshot(root, "FAKEDLL", SHA256)
    assert caught.value.code == ops.TARGET_NOT_FOUND
    # The unchanged binary still loads.
    (root / "FAKEDLL.dll").write_bytes(BINARY)
    assert ops._target_snapshot(root, "FAKEDLL", SHA256) is not None


def test_serve_restore_does_not_clobber_a_successor_handler() -> None:
    """A second ``serve`` in this process displaces the first's stop handler;
    the first's exit must not restore over it (see cli._stop_on_sigterm).

    Restoring the stale previous handler unconditionally leaves SIGTERM at
    its default disposition while the successor is still serving, so the
    drain arm the successor installed is gone exactly when it is needed.
    Exercises the real splice helper ``serve`` installs through: out-of-order
    exit must end at the original disposition in either order, never
    resurrecting the outer install's dead handler (the identity-only guard
    left the outer handler live again after the inner exit).
    """
    import signal

    def _noop() -> None:
        pass

    original = signal.getsignal(signal.SIGTERM)
    try:
        restore_a = ops._install_stop_handler(signal.SIGTERM, _noop)
        handler_a = signal.getsignal(signal.SIGTERM)
        restore_b = ops._install_stop_handler(signal.SIGTERM, _noop)
        handler_b = signal.getsignal(signal.SIGTERM)
        assert handler_b is not handler_a
        # Outer exits first: successor stays live, spliced to original.
        restore_a()
        assert signal.getsignal(signal.SIGTERM) is handler_b
        # Inner exits: lands on original, not on the dead outer handler.
        restore_b()
        assert signal.getsignal(signal.SIGTERM) is original
        # In-order exit on a fresh pair also ends at the original.
        restore_a = ops._install_stop_handler(signal.SIGTERM, _noop)
        handler_a = signal.getsignal(signal.SIGTERM)
        restore_b = ops._install_stop_handler(signal.SIGTERM, _noop)
        restore_b()
        assert signal.getsignal(signal.SIGTERM) is handler_a
        restore_a()
        assert signal.getsignal(signal.SIGTERM) is original
    finally:
        signal.signal(signal.SIGTERM, original)
