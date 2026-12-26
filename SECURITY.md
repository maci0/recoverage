# Security policy

## Supported versions

The current release line is `12.x`. One maintainer develops `recoverage` as a
single-machine tool and supports only the version currently shipped. Older
versions receive no backports.

| Version | Supported |
|---------|-----------|
| 12.x (current; `__version__` in `src/recoverage/__init__.py`, tagged `v12.5.1`) | yes |
| < 12.5.1 | no |

`__version__` decides which line is supported. If a build disagrees with the
tag, check the build before this table.

## Reporting a vulnerability

This repository records no private reporting address. Until it does, report a
vulnerability on the project's GitHub issue tracker
(`https://github.com/maci0/recoverage`, the `Repository` URL in
`pyproject.toml`), the only contact channel the repository names. Do not open a
public issue for a vulnerability that is already exploited, or one that
discloses private project material, until a private channel exists.

The path from a report to a shipped fix, the security owner and the review
cadence are not documented yet either.

## Deployment assumption

`recoverage serve` binds loopback by default (`config.DEFAULT_BIND`,
`src/recoverage/config.py`) and is unauthenticated unless a token is
configured. A non-loopback bind requires both `--allow-remote` and a token
(`--token` / `RECOVERAGE_TOKEN`). Without either one, `cli._remote_bind_gate`
(`src/recoverage/cli.py`, shared by `serve` and `recoverage config`) refuses at
startup with exit 1, so a remote `serve` cannot publish sources and binaries
unauthenticated. A configured dashboard token must hold at least 32 bytes on
either bind (`config.MIN_TOKEN_BYTES`, `src/recoverage/config.py`, shared with
the ops worker). A WSGI host that mounts `recoverage.webapp.app` bypasses this
check entirely (see below).

HTTP file routes serve the configured target source roots and binaries that lie
within the project, plus the fixed `<project>/src` and `<project>/original`
trees. Binary slices use configured, contained binary paths, and Potato source
reads use a contained `sourceRoot`. Portable exports alone do not include those
files. The unauthenticated loopback bind is a deliberate assumption about the
deployment, and it is the first entry in the risk-ranked table in
[`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).

The bundled listener does not support TLS, so a non-loopback deployment has no
transport security, and the token travels as a URL parameter. The threat model
ranks that as risk 4. The auth cookie carries `Secure` only when the request
itself arrived over TLS (`server.request_is_https`, `src/recoverage/server.py`,
which since `6c1e580` reads `wsgi.url_scheme` alone and ignores
client-supplied `X-Forwarded-Proto`). A TLS-terminating proxy must set
`wsgi.url_scheme` itself.

`/` exchanges a `?token=` share link for an HttpOnly cookie
(`server.set_auth_cookie`, `src/recoverage/server.py`), and the SPA then removes
the parameter from `window.location` (`web/app/App.tsx`), so the value does not
stay in the address bar, the current history entry or a bookmark. The request
line, an upstream proxy's access log, a pasted link, and a URL copied before the
page settles still carry the token. Treat a token shared as a link as disclosed
to every system that saw the request.

## Backups hold exported project facts

`recoverage backup` requires an explicit `RECOVERAGE_SNAPSHOTS` directory
and archives its portable coverage documents. Live project metadata, history and
verification evidence belong to Rebrew's canonical stores, and backup and restore
never write those stores. Preserve historical exports with
`rebrew coverage import-history --snapshots <directory>` before retiring them.
Keep configured inventory files even if they live under `db/`.

An explicit `backup --to` destination is a rolling slot. A repeat run replaces it
only after the new archive is staged, verified and atomically published, and
restores the previous verified bytes if verification fails after publication.
Stamped default archives are never overwritten
(`backup._stage_verified_candidate` / `_verify_published_backup`,
`src/recoverage/backup.py`).

Members are written `0o600`, and the archive's `manifest.json` records every
member's size and sha256. `recoverage restore` checks all of them before it
writes anything. The archive is not encrypted and has no integrity protection at
rest beyond those digests. Treat an archive that reaches a shared filesystem, a
container volume or second storage as a disclosed copy of the project's
reverse-engineering output, and review `$RECOVERAGE_BACKUP_DIR` like any other
environment input.

`recoverage restore ARCHIVE` replaces the coverage documents in the explicitly
selected portable directory. A live service continues reading its canonical
project inputs. The command takes no authentication, because it is local and
trusts whoever holds the filesystem. It refuses to overwrite a document whose
bytes differ unless `--force` is given, and `--force` overrides that check and no
other.

The served pages do not show that a restore happened, so a reader cannot tell a
rollback from a rebuild. Since `75eb49f2` a completed restore (and a no-op
repeat) logs at INFO through the package's logger (`backup._restore_backup`,
`src/recoverage/backup.py`, event `backup_restored` naming the archive, the
destination and the document count), and backup prune failures log at WARNING.
Neither records an operator identity, and `/api/health` has no restore counter,
so a deployment that needs attribution keeps its own audit trail.

Since `4117251` `write_backup` and `restore_backup` take a cross-process advisory
lock (`backup._backup_file_lock`, `src/recoverage/backup.py`), so a cron retry and
a CLI run over the same directory cannot interleave.
`recoverage restore-drill ARCHIVE --into DIR` (`src/recoverage/cli.py`,
`1bc9d11`) restores an archive into a fresh drill directory without touching the
live snapshot directory. The threat model lists these as risks 12 and 13,
boundary 9, and unmitigated 16 and 17. `docs/RECOVERY.md` has the drill steps.

## Running under a WSGI host

`recoverage.webapp.app` (`src/recoverage/webapp.py`) is the same fully routed
application, and a WSGI host may serve it directly instead of running
`recoverage serve`. Two things differ:

- The host must install the controls `serve` installs when it starts.
  `server.configure_security(...)`, in `src/recoverage/server.py`, sets the
  bearer token, the CORS allowlist and the `Host` allowlist, and every one of
  its defaults is off: no token, no CORS, and no `Host` validation. It refuses a
  bad value with `ConfigError` and stores nothing (`b1ced415`): a token carrying
  whitespace or a control character, a CORS origin no browser could send, or a
  single string passed where either collection belongs. A host that mounts the
  app without calling it serves the whole project unauthenticated.
  `cli._remote_bind_gate` in `src/recoverage/cli.py` does not apply, because only
  the CLI runs it.
- The connection cap, the per-connection deadline and the keep-alive framing
  live in `src/recoverage/devserver.py`, not in the app. Behind a WSGI host, the
  host decides them.

`docs/THREAT_MODEL.md` lists this as boundary 8 and counts it under risk 1.

## The ops worker is a second listener

`recoverage ops serve` (`src/recoverage/ops.py`) answers `POST /<op>` over HTTP
through rebrew's ops server. Its credential is always mandatory:
`RECOVERAGE_OPS_TOKEN` must hold at least `MIN_TOKEN_BYTES` (32) bytes or the
process refuses to start. The token comes from the environment only, never from a
CLI flag. `--workspace` is required and confines every request's `project_dir`.
`--allowed-hosts` and `--concurrency` limit who may call and how many calls run
at once. The dashboard's `--token` has the same 32-byte minimum when set
(`config.MIN_TOKEN_BYTES`, `config.validate_token`, `src/recoverage/config.py`).
It is optional on a loopback bind and required for a remote bind from the CLI.

Since `c3d0b94b` a non-loopback `--host` is refused before binding unless
`RECOVERAGE_ALLOW_REMOTE=1` is set (`config.allow_remote`,
`src/recoverage/config.py`; `serve_command`, `src/recoverage/ops.py`; the
loopback names are `server.LOOPBACK_HOSTS`, read by value). `ops serve` has no
`--allow-remote` flag, so the variable is the only way to acknowledge it. The
threat model lists this as boundary 10, risk 15 and unmitigated 18.

## Threat model

`docs/THREAT_MODEL.md` is the maintained model: the attack surface, the trust
boundaries, the risks ranked by exploitability and impact, the mitigations that
exist in code with file references, the ones that do not, and the abuse cases.
Its scope statement says which deployment it covers. It does not address claims
outside that scope.

Its header records the date and the commit it was last read against. A change to
`src/recoverage/` that landed after that commit is unreviewed until the model
names it. Every claim in that file carries a file reference.
