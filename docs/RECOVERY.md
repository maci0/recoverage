# Recovery runbook

Recoverage normally reads live Rebrew project inputs, and its refresh writes no
coverage files (the only file written is the cross-process regen lock).
`recoverage backup` does not back up that project. Preserve its source,
configuration, inventories, layout packages, function/data/type metadata and
reference binaries through the project's own version control and backups.

## State inventory

| State | Owner | Recovery |
|---|---|---|
| Function identities, verdicts and `status_history` | Rebrew function metadata | Restore the canonical project store |
| Data identities and verification evidence | Rebrew data metadata | Restore the canonical project store |
| Binary, inventory, source and layout evidence | Project | Restore the matching project inputs |
| Portable `coverage-<target>.toml` exports | Explicit snapshot directory | Verified `recoverage backup` / `restore` |
| Original binary and source tree named in `metadata.paths` (`originalDll`, `sourceRoot`), plus the implied `src/<target>` tree a document with no paths serves from | Owning project (rebrew writes them as project-relative paths and copies neither into the export; the server resolves them against the project) | Not archived. `backup` names each one it left out (`Left out` on stderr, `left_out` in `--json`; a document with no `sourceRoot` reports the implied tree as `sourceRoot (implied)`). Back them up through the project |
| Parse caches and in-process memos | Recoverage | Rebuilt on demand |
| Retained ops inputs: staged files, the selected binary, and any temp snapshot a call builds under the ops workspace | `RECOVERAGE_OPS_FILESTORE` / `RECOVERAGE_OPS_WORKSPACE` (`recoverage ops call`/`serve`) | Not covered by `recoverage backup`. Back the filestore directory up with the backend that staged it, which can supply the objects again only while it retains them. Keyed objects are checked against the request's SHA-256: a missing or mismatched object refuses the call and never yields empty coverage. The backend's retained manifest remains the record |
| Retention prune (`_RETENTION_COUNT`) | `recoverage backup` | Deletes archives past 30, and only after the new archive and every retained archive verify. If a retained archive does not verify, the prune is skipped, because an older archive may be the only one that predates the corruption, and the freshness monitor reports the corrupt one. Every deletion is logged by archive name (`backup: pruned N archive(s) beyond the 30 retained …`, event `backup_pruned`) |
| Portable parse cache (`$XDG_CACHE_HOME/recoverage/documents/`, JSON slots keyed by document SHA-256) | `recoverage.documents` | Not backed up and not needed: it is rebuilt by parsing the snapshot again. A lost or corrupt slot is a cache miss, never a wrong document, because the digest check refuses it. Do not restore a cache slot as data. If a slot directory is copied with a host image, delete it with the image's snapshot set |

The ops workspace holds scratch data. A retained snapshot is a temp directory
under it, removed when the call returns. Losing it mid-call aborts the call and
corrupts no served document.

The filestore is the backend's object store, addressed by retained keys and
hashed on read. Treat it as ephemeral input. The record is the backend's own
retained manifest.

`recoverage backup` archives neither directory, and a restore does not claim to
bring them back. Back the filestore up with its backend and copy it off-host
together with the backup archive.

Before retiring older exports, run
`rebrew coverage import-history --snapshots <directory> --dry-run`, review the
counts, then run the same command without `--dry-run`. This preserves historical
transitions without changing current verdicts. Keep the original exports until
you have checked that import and the resulting live view.

## Recovery procedures

For a live project, restore damaged inputs from a matching project backup and run
`recoverage check --min-coverage 0 --json`. Input changes refresh the view
automatically, and `recoverage regen` requests an immediate read. A missing or
corrupt target is reported by name while healthy targets remain available. Never
restore a portable export over a canonical metadata file.

For explicit offline snapshots, select their directory for each operation:

```bash
RECOVERAGE_SNAPSHOTS=/srv/snapshots recoverage backup --to /srv/backups/nightly.tar
RECOVERAGE_SNAPSHOTS=/srv/restored recoverage restore /srv/backups/nightly.tar
RECOVERAGE_SNAPSHOTS=/srv/restored recoverage check --min-coverage 0 --json
```

Stop readers during a restore. Restore validates every member before it
publishes any file. Two cases need `--force`:

- An existing file differs from the archive. Review the named files before you
  choose to replace them.
- The destination holds a coverage document the archive does not. `--force`
  removes it, so the restored directory holds exactly the archive's coverage
  documents. Files that are not coverage documents are untouched.

A backup whose source directory changes while its documents are being read (an
export landing mid-read) is refused, because the archive would mix two builds.
Schedule exports and backups so they do not overlap, and let the non-zero exit
raise the alert.

When a write fails, restore rolls the earlier replacements back. If the rollback
also fails, the error names the directory that retains the original files.

A process or machine crash can leave a `.restore-*` directory behind, and
restore refuses while one is present. Its `previous/` files are the only copy of
the pre-restore documents. Inspect them, restore those files by hand if needed,
remove the directory, then retry before serving the exports. A retry with
`--force` instead discards the leftover directory, warns by name, and finishes
the restore, because `--force` already authorizes discarding the originals.

A drill killed while publishing can be rerun into the same directory when that
directory holds a strict subset of the archive's members, byte for byte. Any
other entry or a differing document refuses the drill.

Offline readers detect restored files automatically. `regen` refuses offline
mode, because only Rebrew can derive a fresh export from the original inputs.

## RPO and RTO

RPO is the backup cadence. With the nightly schedule below, a portable export
can be up to 24 hours old at restore time, plus any export written since the last
run. This package has no point-in-time recovery. For logical corruption (bad
code writing bad data for hours), restore the newest archive that predates it.

A portable archive cannot recover project inputs it never contained: canonical
metadata, source, configuration and binaries. They have no RPO here. Recover
them from the Rebrew project. A backup names the `metadata.paths` it left out.

Measure the RTO. Run the drill against a copy of the production-sized snapshot,
record the elapsed time, and budget that figure plus the time to copy the archive
from its volume.

## Backup schedule

Use a separate backup volume and state the schedule's time zone explicitly.

Keep an offsite or separate-account copy as well. A backup in the same account,
region or credential boundary as the snapshot directory can be deleted with it
(ransomware, operator error, account loss), so copy the archive to a separate
failure domain after `backup` succeeds. Nothing in this repo makes that copy.
The operator arranges it.

The default location does not meet either of these two rules:

1. The archive must leave the snapshot tree. The default `backups/` is a sibling
   of the snapshot directory under the same parent, so one recursive delete of
   that parent takes both. `backup` warns on every write whose archive stays in
   that parent tree, the default included. It still writes the archive, because
   the usual `/srv/backups` layout is a sibling too. Set `RECOVERAGE_BACKUP_DIR`
   to a separate volume, account or region, or copy each archive out, before you
   rely on the schedule. Act on the warning.
2. One credential must not be able to delete both. Give the credential that
   writes backups create and append rights only on the retained copies
   (immutable object lock, bucket versioning, or a separate account), and give
   deletion rights to a different principal. If a single key can overwrite the
   rolling slot and remove the stamped set, the offsite copy does not survive a
   malicious deletion, a mistaken `rm`, or a bad deploy of the backup job. State
   which arrangement you run. With neither, you accept that only the loss of the
   instance is covered.

Watch the archive count. With 30 stamped archives in the directory, `backup`
refuses every document set that differs from the newest archive, with `identical
backup is no longer the newest`, and exits non-zero. The check is meant for a
retry of an old set whose archive was already pruned, and it refuses new
documents too. Move the oldest archive to other storage before the 31st run.
Until you do, the schedule saves no new recovery point.

The snapshot directory may be read-only, such as removable media mounted
read-only or an export copied beside the backups. Backup only reads it, so its
cross-process lock does nothing there: a directory no process can write cannot be
mid-restore. The archive directory must be writable, and so must a restore or
drill destination. A refusal on either names the directory and tells you to make
it writable.

```cron
CRON_TZ=UTC
17 3 * * * RECOVERAGE_SNAPSHOTS=/srv/snapshots RECOVERAGE_BACKUP_DIR=/srv/backups recoverage backup --json >> /var/log/recoverage-backup.log 2>&1
42 4 * * 0 recoverage verify-backups /srv/backups >> /var/log/recoverage-backup.log 2>&1
42 5 1 * * drill_dir=/srv/drill-check-$(date -u +%Y%m); recoverage restore-drill "$(ls /srv/backups/coverage-*.tar | sort | tail -n 1)" --into "$drill_dir"; drill_rc=$?; if [ $drill_rc -eq 0 ]; then rm -rf "$drill_dir"; else echo "restore-drill failed rc=$drill_rc; drill copy left at $drill_dir for inspection" >> /var/log/recoverage-backup.log 2>&1; fi; exit $drill_rc
```

The archive is verified before success is reported. Archive timestamps use UTC.
On hosts whose cron lacks `CRON_TZ`, configure the daemon's time zone.

The drill picks the newest archive by its stamped name. `sort` on the
fixed-width UTC stamps is chronological order. Do not use `ls -t`: file mtimes
follow the host clock, so after a backward clock step the newer archive can carry
the older mtime, and the drill would test the wrong archive.

A destination inside the coverage directory is refused. A destination anywhere
else in its parent tree warns on every write, because one recursive deletion of
that tree removes the archive and the data it protects.

Alert on the job itself. A missing log line or a non-zero exit is a missed
backup, and an empty coverage directory exits 1 and writes no archive. A job that
stops running reports no failure, so monitor the backup directory too:

```cron
CRON_TZ=UTC
30 4 * * * recoverage check-backup /srv/backups >> /var/log/recoverage-backup.log 2>&1; check_rc=$?; echo "check-backup rc=$check_rc" >> /var/log/recoverage-backup.log; test $check_rc -eq 0
15 5 1 * * recoverage verify-backups /srv/backups >> /var/log/recoverage-backup.log 2>&1; verify_rc=$?; echo "verify-backups rc=$verify_rc" >> /var/log/recoverage-backup.log; test $verify_rc -eq 0
```

These lines alert only if the scheduler surfaces a non-zero exit or something
watches the log. Wire the same exit codes to the cron daemon's mail, a systemd
`OnFailure=` unit, or a heartbeat the job sends only on success, and treat a
missing heartbeat as a failure. The drill line follows the same rule: it removes
its dated directory only on success, so a failed drill exits non-zero and leaves
its files on disk.

### A schedule that writes one explicit archive

`recoverage backup --to /srv/backups/nightly.tar` writes a rolling slot: each run
replaces the previous archive. The new archive is staged, verified and atomically
published first, and a failed replacement restores the previous verified bytes
under the same name.

A repeat run over unchanged documents leaves a fresh slot as it is. Past the
overdue bound it publishes the archive again with a new manifest `created`, so a
nightly run over unchanged coverage cannot exit 0 over a slot `check-backup`
already refuses as overdue.

Retention pruning does not apply to a rolling slot, so it is a single recovery
point. Copy each archive off-host before the next run replaces it, or use the
stamped schedule above when you need older archives to recover from logical
corruption.

`check-backup /srv/backups` also monitors this schedule. With no stamped archive
present it reads the newest `*.tar` backup back, takes its age from the manifest
`created`, and refuses a corrupt or overdue one. Do not mix both schedules in one
directory and expect `check-backup` to check the age of both: with a stamped
archive present, the slot is verified but its age is not checked.
`verify-backups` covers both kinds (every stamped archive, then every regular
unstamped `*.tar`), so the weekly run fails on a corrupt slot beside a healthy
stamped set.

### What `check-backup` checks

`check-backup` exits 1 when the backup directory does not exist, when it holds
neither a stamped archive nor an explicit `--to` archive, or when its newest
archive is older than `--max-age-hours` (default 25, one missed nightly run plus
an hour of slack). A schedule that runs less often than daily passes its own
`--max-age-hours`.

It also verifies every stamped archive in the retention set, because age alone
would pass a corrupt or truncated archive that then fails the restore. That
includes the oldest one, which a restore after logical corruption may need. In a
directory that also holds explicit `--to` slots, every slot is read back, so a
corrupt `nightly.tar` fails the daily monitor. A fresh slot cannot hide an
overdue stamped set, and an old but intact slot beside a fresh stamped set
passes. With no stamped archive, only the newest explicit archive is read back.
A symlink named like a stamped archive never counts as a backup.

Between drills, run `recoverage verify /srv/backups/nightly.tar` on an archive an
older run wrote or that was copied to another volume. It writes nothing and needs
no `RECOVERAGE_SNAPSHOTS`. It names what the archive left out (`Left out` on
stderr, `left_out` in `--json`), worked out from the archived documents.

The weekly `verify-backups` cron line checks the whole retention set separately
from the daily monitor, so a corrupt archive fails a scheduled job with its own
log line.

## Restore drills

Run a drill against a fresh directory and leave the live source untouched.
`restore-drill` verifies the archive in full, restores it into an empty drill
directory, and reads the restored set back through the coverage loader the
dashboard uses. It never reads or writes `RECOVERAGE_SNAPSHOTS`.

It refuses a drill directory that already holds files, with one exception: you
can rerun the same archive into the same directory. Next month's drill restores a
different archive, so it needs a different directory. The scheduled line above
uses a fresh dated directory and removes it on success. On failure the drill copy
stays on disk for inspection. Remove it by hand before the next run.

```bash
drill=$(mktemp -d)/snapshots
# 1. Re-prove the whole retention set before drilling one archive.
recoverage verify-backups /srv/backups
# 2. Drill-restore the archive into the fresh directory, timing it for
#    the RTO budget. `time` is a shell keyword in bash/sh but not in
#    every cron shell. Prefix it with `command` where it may be an alias,
#    or wrap the line so that a missing `time` fails the job.
time recoverage restore-drill /srv/backups/nightly.tar --into "$drill"
```

Record the archive, elapsed time and document count the drill prints, then remove
the drill copy after inspection. A successful `tar -tf` alone does not validate an
archive. Drill at least quarterly, and after every change to the backup format or
retention.

The drill also prints the archive's `left_out` set (in `--json`, or as the same
`Left out` lines `backup` prints). Read it. A drill passes on the archived bytes
alone, even when a binary or source tree the archive refers to has moved since,
and the `left_out` names are where you notice.

`make backup-drill` (in `make all` and CI, so it runs on every merge) runs the
same steps on synthetic data. It builds the sample coverage in a scratch tree,
writes and verifies an archive there, restores it into a fresh directory and
reads the result back through the coverage loader. It touches no operator archive
and no live `RECOVERAGE_SNAPSHOTS` selection.

### Logical corruption: restore order

A bad export or a bad deploy can write documents that look plausible and are
wrong. The archives are the only recovery points. Restore the **newest archive
that predates the corruption**. Look for it in the stamped set: the rolling `--to`
slot holds only the latest run, and a bad run that lasts for hours overwrites it
first.

Follow this order:

1. Stop writers and readers of the target directory. A writer that is still
   running brings the corrupted build back.
2. `verify` that archive.
3. `restore-drill` it into a fresh directory.
4. Serve the drill directory and confirm the figures.
5. Restore for real.

If every retained archive postdates the corruption, canonical
`rebrew-project.toml`, `src/` and `original/` remain, and `regen` derives coverage
from them again. RPO is then the last good export, and RTO the re-export plus
re-import.

### Incident access: the token is not in the backup

A dashboard with `RECOVERAGE_TOKEN` set answers `401` everywhere until you supply
the token again. The token is never in an archive, a document or health output.
Before an incident, write down where it lives outside the host being recovered
(vault, password manager, sealed envelope) and who can retrieve it at night. The
credentials for the offsite copy must not live only on the instance they protect
either. Rotate the token after any suspected compromise, before you expose the
restored service again. If you restore with no token set, the dashboard is
unauthenticated, so do that only on purpose.

## Recovering without this tool

Archives are POSIX tar files with flat members: the `coverage-<target>.toml`
documents and `manifest.json`. An archive an older release wrote may also hold
the original binary a document named (`originalDll`), flattened to its basename.
Extract into an offline snapshot directory. The manifest records each member's
size and SHA256. Verify those digests before serving restored data.

## What a backup leaves out

Recoverage backup excludes canonical project metadata, source (including any
`metadata.paths.sourceRoot` tree), the original binary (`metadata.paths.originalDll`),
configuration, build output, caches, and the ops filestore and workspace above.
Back up those through their owning project or backend.

The ops `--filestore` (`RECOVERAGE_OPS_FILESTORE`) is a retained-object store
owned by the Rebrew worker. Schedule it on its own host-level backup: it is the
only state next to recoverage that a dashboard restore does not recreate. A
filestore on the same disk as the snapshots is one failure domain, not two
copies.
