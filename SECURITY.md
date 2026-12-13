# Security Policy

## Supported versions

The current release line is `11.x`. `recoverage` is a single-developer,
single-machine tool: it is supported on the version the maintainer ships, and
older versions receive no backports.

| Version | Supported |
|---------|-----------|
| 11.x (current; `__version__` in `src/recoverage/__init__.py`, tagged `v11.3.0`) | yes |
| < 11.3.0 | no |

The supported line is what `__version__` says, so a build that disagrees with
the tag is the thing to look at first rather than this table.

## Reporting a vulnerability

No reporting address is recorded in this repository. Until one is, a report
belongs on the project's GitHub issue tracker
(`https://github.com/maci0/recoverage`, the `Repository` URL in
`pyproject.toml`), which is the only contact channel the repository names. Do
not open a public issue for a vulnerability that is already exploited or that
discloses private project material until a private channel exists.

There is no documented path from a report to a shipped fix, and no security
owner or review cadence is recorded either. Those are gaps, not policy, and
this document does not fill them with a guess.

## Deployment assumption

`recoverage serve` binds loopback by default (`config.DEFAULT_BIND`,
`src/recoverage/config.py`) and is unauthenticated unless a token is
configured. A non-loopback bind requires BOTH `--allow-remote` and a token
(`--token` / `RECOVERAGE_TOKEN`): `cli._remote_bind_gate`
(`src/recoverage/cli.py`) refuses at startup with exit 1 (shared by `serve` and
`recoverage config`) without the acknowledgement, and without the token even
with it, so a remote `serve` cannot publish sources and binaries
unauthenticated. A configured dashboard token must hold at least 32 bytes on
either bind (`config.MIN_TOKEN_BYTES`, `src/recoverage/config.py`, shared with
the ops worker), and a WSGI host mounting
`recoverage.webapp.app` bypasses this gate entirely (see below). A
loopback bind remains unauthenticated unless a token is configured. HTTP file routes serve configured target source roots and binaries
only within the project, plus the fixed `<project>/src` and `<project>/original`
trees; binary slices use configured contained binary paths, and Potato source
reads use a contained `sourceRoot`. Portable exports alone do not include those
files. That is the deployment's assumption, not a defect, and it is the first
entry in the risk-ranked table in
[`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).

The bundled listener speaks no TLS, so a non-loopback deployment has no
transport security either, and the token travels as a URL parameter. The model
names that as risk 4. The auth cookie carries `Secure` only where the request
itself arrived over TLS (`server.request_is_https`, `src/recoverage/server.py`,
which since `6c1e580` reads `wsgi.url_scheme` alone and ignores
client-supplied `X-Forwarded-Proto`); a TLS-terminating proxy must set
`wsgi.url_scheme` itself. The share-link form is narrowed on the client side: `/`
exchanges `?token=` for an HttpOnly cookie (`server.set_auth_cookie` in
`src/recoverage/server.py`, named by symbol rather than by line) and the SPA
then removes the parameter from
`window.location` (`web/app/App.tsx`), so the value does not stay in the
address bar, the current history entry or a bookmark. That is a client-side
window, not a transport change: the request line, an upstream proxy's access
log, a pasted link, and a URL copied before the page settles all still carry
the bearer value, so a token shared as a link should be read as disclosed to
every system that saw the request.

## Backups hold exported project facts

`recoverage backup` requires an explicit `RECOVERAGE_SNAPSHOTS` directory
and archives its portable coverage documents. Live project metadata, history and
verification evidence belong to Rebrew's canonical stores; backup/restore never
write those stores. Preserve historical exports with
`rebrew coverage import-history --snapshots <directory>` before retiring them.
Keep configured inventory files even if they live under `db/`. An explicit
`backup --to` destination is a rolling slot: a repeat run replaces it only
after the new archive is staged, verified and atomically published, restoring
the previous verified bytes if post-publication verification fails; stamped
default archives are never overwritten (`backup._stage_verified_candidate` /
`_verify_published_backup`, `src/recoverage/backup.py`).

Members are written `0o600` and every member's size and sha256 are recorded in
the archive's `manifest.json`, which `recoverage restore` re-checks in full
before it writes anything. There is no encryption and no at-rest integrity
beyond those digests, so an archive that reaches a shared filesystem, a
container volume or second storage should be read as a disclosed copy of the
project's reverse-engineering output, and `$RECOVERAGE_BACKUP_DIR` deserves the
same scrutiny as any other environment input.

`recoverage restore ARCHIVE` replaces the coverage documents from that file,
in the explicitly selected portable directory. A live service continues reading
its canonical project inputs. It takes no
authentication, because it is a local command and the holder of the filesystem
is the trust. It refuses to overwrite a document whose bytes differ unless
`--force` is given, and `--force` overrides that check and no other. A restore
leaves no marker in the served
output, so a rollback and a rebuild are indistinguishable to a reader of the
served pages. A completed restore (and a no-op repeat) does log at INFO
through the package's logger since `75eb49f2` (`backup._restore_backup`,
`src/recoverage/backup.py`, event `backup_restored` naming the archive, the
destination and the document count), and backup prune failures are
WARNING-logged; neither records an operator identity, and no restore counter
appears in `/api/health`, so a deployment that needs attribution keeps its own
audit trail. Since `4117251` `write_backup`/`restore_backup` also take a
cross-process advisory lock
(`backup._backup_file_lock`, `src/recoverage/backup.py`), so a cron retry
and a CLI run over the same directory converge instead of interleaving.
`recoverage restore-drill ARCHIVE --into DIR` (`src/recoverage/cli.py`,
`1bc9d11`) proves an archive restores into a fresh drill directory without
touching the live snapshot directory. The model
carries that as risks 12 and 13, boundary 9, and unmitigated 16 and 17;
`docs/RECOVERY.md` carries the operational drill.

## Running under a WSGI host

`recoverage.webapp.app` (`src/recoverage/webapp.py`) is the same fully routed
application, and a WSGI host may serve it directly instead of running
`recoverage serve`. Two things a reader should know before choosing that:

- The controls `serve` installs as a side effect of starting are the host's to
  install. `server.configure_security(...)`, in `src/recoverage/server.py`,
  sets the bearer token, the CORS allowlist and the `Host` allowlist, and
  every one of its defaults is off: no token, no CORS, and no `Host`
  validation. It is fail-fast (`b1ced415`): a token carrying whitespace or a
  control character, a CORS origin no browser could send, or a single string
  passed where either collection belongs is refused with `ConfigError`
  rather than stored, so a host cannot install a policy that silently
  differs from the one it wrote. A host that mounts the app without calling it serves the whole
  project unauthenticated, and `cli._remote_bind_gate` in
  `src/recoverage/cli.py` does not apply: it is the CLI's acknowledgement
  rather than a property of the app.
- The connection cap, the per-connection deadline and the keep-alive framing
  live in `src/recoverage/devserver.py`, not in the app. Behind a WSGI host they
  are whatever the host enforces, which is the boundary the model ranks.

`docs/THREAT_MODEL.md` carries this as boundary 8 and folds it into risk 1.

## The ops worker is a second listener

`recoverage ops serve` (`src/recoverage/ops.py`) answers `POST /<op>` over HTTP
through rebrew's ops server, and it is the one listener in this package whose
credential is mandatory: `RECOVERAGE_OPS_TOKEN` must hold at least
`MIN_TOKEN_BYTES` (32) bytes or the process refuses to start. The token is
environment-only, never a CLI flag. `--workspace` is required and confines
every request's `project_dir`; `--allowed-hosts` and `--concurrency` bound who
may call and how many calls run at once. The dashboard's `--token` takes the
same 32-byte floor when set (`config.MIN_TOKEN_BYTES`, `config.validate_token`,
`src/recoverage/config.py`); it is optional on a loopback bind and required
beside a CLI remote bind. Since `c3d0b94b` the ops surface takes the same
acknowledgement the dashboard's bind takes: a non-loopback `--host` refuses
before binding unless `--allow-remote` (or `RECOVERAGE_ALLOW_REMOTE=1`,
`config.allow_remote`, `src/recoverage/config.py`) is set
(`serve_command`, `src/recoverage/ops.py`; loopback membership is
`server.LOOPBACK_HOSTS`, read by value), and the token is already mandatory,
so both halves of the dashboard gate are met here. The acknowledgement is
the env var only -- `ops serve` declares no `--allow-remote` flag. The model
carries this as boundary 10, risk 15 and unmitigated 18.

## Threat model

`docs/THREAT_MODEL.md` is the maintained model: the attack surface, the trust
boundaries, the risks ranked by exploitability and impact, the mitigations that
exist in code with file references, the ones that do not, and the abuse cases.
Its scope statement says which deployment it covers; claims outside that scope
are not addressed there.

Its header records the date and the commit it was last read against, so a
reader can tell a current model from a stale one, and a change to
`src/recoverage/` landing after that commit is unreviewed until the model names
it. Every claim in that file carries a file reference.
