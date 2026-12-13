# Recovery runbook

Recoverage normally reads live Rebrew project inputs. Its refresh operation
writes no coverage files (the only file written is the cross-process regen lock). Preserve source, configuration, inventories, layout
packages, function/data/type metadata and reference binaries through the project’s
own version control and backups. `recoverage backup` never backs up that project.

## The state inventory

| State | Owner | Recovery |
|---|---|---|
| Function identities, verdicts and `status_history` | Rebrew function metadata | Restore the canonical project store |
| Data identities and verification evidence | Rebrew data metadata | Restore the canonical project store |
| Binary, inventory, source and layout evidence | Project | Restore the matching project inputs |
| Portable `coverage-<target>.toml` exports | Explicit snapshot directory | Verified `recoverage backup` / `restore` |
| Original binary and source tree named in `metadata.paths` (`originalDll`, `sourceRoot`), plus the implied `src/<target>` tree a path-less document serves from | Owning project (rebrew writes them as project-relative paths and copies neither into the export; the server resolves them against the project) | **Not archived.** `backup` names each one it left out (`Left out` on stderr, `left_out` in `--json`; a document spelling no `sourceRoot` reports the implied tree as `sourceRoot (implied)`). Back them up through the project |
| Parse caches and in-process memos | Recoverage | Rebuilt on demand |
| Retained ops inputs: staged files, the selected binary, and any temp snapshot a call builds under the ops workspace | `RECOVERAGE_OPS_FILESTORE` / `RECOVERAGE_OPS_WORKSPACE` (`recoverage ops call`/`serve`) | Not covered by `recoverage backup`; back the filestore directory up with the backend that staged it (it is re-suppliable only while that backend retains the objects). Keyed objects are checked against the request's SHA-256: missing or mismatched objects refuse the call rather than yielding empty coverage. The backend's retained manifest remains the record. |
| Retention prune (`_RETENTION_COUNT`) | `recoverage backup` | Deletes archives past 30 only after the new archive verifies **and every retained survivor verifies**. A prune that deletes against an unverified survivor discards the recovery point for logical corruption discovered later; it skips instead and the freshness monitor surfaces the corruption. Every deletion is logged (`backup: pruned N archive(s) beyond the 30 retained …`, event `backup_pruned`), naming each archive removed, so the oldest recovery point never vanishes unaudited |
| Portable parse cache (`$XDG_CACHE_HOME/recoverage/documents/`, JSON slots keyed by document SHA-256) | `recoverage.documents` | **Not backed up and not needed**: a derived cache, rebuilt by parsing the snapshot again. A crash-lost or corrupt slot is a miss, never a wrong document (the digest gate refuses it). Do not restore a cache slot as data; if a slot directory is copied with a host image, delete it with the image's snapshot set |

The ops workspace holds scratch: a retained snapshot is a temp directory
under it, removed when the call returns. Its loss mid-call aborts the call
rather than corrupting a served document. The filestore is the backend's
object store, keyed by retained keys and hashed on read; treat it as
ephemeral input, never as the record; the record is the backend's own
retained manifest. Neither directory is archived by `recoverage backup`;
back the filestore up with its backend and copy it off-host with the
backup archive,
and neither needs to be for a restore to be honest: a restore that
claimed them would be claiming bytes it never read.

Before retiring older exports, run
`rebrew coverage import-history --snapshots <directory> --dry-run`, review the
counts, then run the same command without `--dry-run`. This preserves historical
transitions without changing current verdicts. Keep the original exports until
that import and the resulting live view have been checked.

## Recovery procedures

For a live project, restore damaged inputs from a matching project backup and run
`recoverage check --min-coverage 0 --json`. Input changes refresh the view automatically;
`recoverage regen` requests an immediate read. A missing or corrupt target is
reported explicitly, while healthy targets remain available. Never restore a
portable export over a canonical metadata file.

For explicit offline snapshots, select their directory for each operation:

```bash
RECOVERAGE_SNAPSHOTS=/srv/snapshots recoverage backup --to /srv/backups/nightly.tar
RECOVERAGE_SNAPSHOTS=/srv/restored recoverage restore /srv/backups/nightly.tar
RECOVERAGE_SNAPSHOTS=/srv/restored recoverage check --min-coverage 0 --json
```

Restore validates every member before publishing files. Existing differing
files require `--force`; review the named files before choosing to replace them.
Coverage documents in the destination that the archive does not hold are
refused without `--force` and removed with it, so a restored directory is the
archive's set rather than a merge with whatever a bad build or a deleted
target left behind; files that are not coverage documents are untouched.
Stop readers during restore. A backup whose source directory changes
while its documents are being read (an export landing mid-read) is refused
rather than archived as a mixture of two builds -- schedule exports and
backups so they do not overlap, and let the non-zero exit alert rather
than relaxing the refusal. A handled write failure rolls earlier replacements
back; if rollback also fails, the error names the directory retaining the original
files. A process or machine crash can leave a `.restore-*` directory behind;
restore refuses while one is present; its `previous/` files are the only copy of
the pre-restore documents, so inspect them, restore those files by hand if needed,
remove the directory, then retry before serving the exports. The one exception
is a retry with `--force`: it discards the leftover staging directory (warning
by name) and converges on the archive's state, because `--force` already
authorizes discarding the pre-restore originals the leftover holds. A drill
killed mid-publish likewise converges on rerun when the directory holds a
strict subset of the archive's members, byte for byte; any other entry or
differing document still refuses as a dirty drill.
Offline readers detect restored files automatically. `regen` refuses offline
mode because only Rebrew can derive a fresh export from the original inputs.

## RPO and RTO

RPO is the backup cadence: with the nightly schedule below, a portable export
can be up to 24 hours old at restore time, plus any export written between
runs that the next nightly backup has not reached yet. The
``metadata.paths`` inputs a backup leaves out (canonical metadata, source,
binaries) are outside the archive by design and have no RPO here at all --
they are recovered from the Rebrew project, not replayed from a snapshot.
The schedule is the only
bound; there is no point-in-time recovery inside this package, so logical
corruption (bad code writing bad data for hours) is recovered by restoring
the oldest archive that predates it, not by replaying transactions. RTO is
measured, not assumed: run the drill against a copy of the production-sized
snapshot, record the elapsed time, and budget that figure plus the time to
copy the archive from its volume. A portable archive cannot recover project
inputs it never contained: canonical metadata, source, configuration and
binaries are outside it by design (see below), and a backup names the
`metadata.paths` it left out.

## Backup schedule

Use a separate backup volume and state the schedule’s time zone explicitly.
Offsite or separate-account copies are expected, not optional: a backup that
lives in the same account, region, or credential boundary as the snapshot
directory can be deleted with it (ransomware, fat-finger, account loss), so
copy the archive to a separate failure domain after `backup` succeeds.
Nothing in this repo provisions that copy; the operator arranges it.

Two rules make that concrete, because the default location alone does not
satisfy them. First, **the archive must leave the snapshot tree**: the
default `backups/` is a sibling of the snapshot directory under the same
parent, so one recursive delete, restore, or `rm -rf` of that parent takes
both. `backup` warns on every write whose archive stays in
that parent tree (the default included) but admits it, because the
`/srv/backups` sibling layout every existing schedule uses is one too —
so set `RECOVERAGE_BACKUP_DIR` (or copy each archive out) to a separate
volume, account, or region before relying on the schedule, and treat
the warning as the finding, not as noise. Second, **one credential must not delete both**: the
backup-writing credential should be create/append-only on the retained
copies (immutable object-lock, bucket versioning, or a separate account),
while deletion rights stay with a different principal; a single key that
can overwrite the rolling slot and remove the stamped set is not an
offsite copy in any disaster that matters (malicious deletion, fat-finger
`rm`, a bad deploy of the backup job itself). The operator states which
one they run; if neither, the accepted risk is instance loss only.

The snapshot directory may be read-only — removable media mounted
read-only, or a copied-out export staged beside the backups it feeds.
Backup only reads it, so its cross-process lock degrades to a no-op
there: a directory no process can write cannot be mid-restore either.
The archive directory still must be writable (that is where the archive
lands), and the same holds for a restore or drill destination. A refusal
on either names the directory and the remedy: make it writable.

```cron
CRON_TZ=UTC
17 3 * * * RECOVERAGE_SNAPSHOTS=/srv/snapshots RECOVERAGE_BACKUP_DIR=/srv/backups recoverage backup --json >> /var/log/recoverage-backup.log 2>&1
42 4 * * 0 recoverage verify-backups /srv/backups >> /var/log/recoverage-backup.log 2>&1
42 5 1 * * drill_dir=/srv/drill-check-$(date -u +%Y%m); recoverage restore-drill "$(ls /srv/backups/coverage-*.tar | sort | tail -n 1)" --into "$drill_dir"; drill_rc=$?; if [ $drill_rc -eq 0 ]; then rm -rf "$drill_dir"; else echo "restore-drill failed rc=$drill_rc; drill copy left at $drill_dir for inspection" >> /var/log/recoverage-backup.log 2>&1; fi; exit $drill_rc
```

A schedule that instead writes one explicit archive
(`recoverage backup --to /srv/backups/nightly.tar`) is monitored by the
same `check-backup /srv/backups` below: with no stamped archive present it
ages the newest `*.tar` backup by its manifest `created` and reads it
back, and refuses a corrupt or overdue one. An explicit destination is a
rolling slot the schedule owns: each run replaces it -- but only after the
new archive has been staged, verified, and atomically published, so the
slot always holds the newest *verified* archive, and a failed replacement
restores the previous verified bytes under the same name. A repeat run
over unchanged documents converges on the slot while it is still fresh;
past the overdue bound it republishes fresh (only the manifest
`created` moves), so a nightly run over unchanged coverage cannot exit
0 over a slot `check-backup` already refuses as overdue. Retention
pruning does not apply to a rolling slot, so it is a single recovery
point: copy each generation off-host before the next run replaces it, or
use the stamped schedule above when the retained set is the
logical-corruption recovery point. Do not mix both schedules in one
directory expecting `check-backup` to verify both: with a stamped archive
present, the explicit fallback never runs and the slot ages unchecked.
`verify-backups` covers both shapes now (every stamped archive, then
every regular unstamped `*.tar`), so the weekly re-proof fails on a
corrupt slot beside a healthy stamped set even though the freshness
monitor's age verdict still reads the stamped arm.

The archive is verified before success is reported. On hosts whose cron lacks
`CRON_TZ`, configure the daemon’s time zone explicitly. Archive timestamps use UTC.
The drill names the newest archive by its stamped name (`sort`, which for the
fixed-width UTC stamps IS instant order), never by `ls -t`: file mtimes follow
the host clock, so a backward clock step between nightly runs leaves the newer
archive carrying the older mtime and the drill would prove a restore of the
wrong generation while `check-backup` reads the right one by name.
Keep the backup volume separate from the snapshot directory: a destination inside
the coverage directory is refused, and a destination anywhere else in
its parent tree warns on every write, because an archive there shares its
failure domain with the data it protects (one recursive deletion of that
tree removes both). The default `backups/` lands in the parent — set
`RECOVERAGE_BACKUP_DIR` to a separate volume or failure domain rather
than relying on it. Alert on
the job itself: a missing log line or a non-zero exit is a missed backup, and an
empty coverage directory exits 1 rather than writing an empty archive. The job
exiting 0 only while it runs means a job that stops running fails nothing, so
monitor the backup directory too:

```cron
CRON_TZ=UTC
30 4 * * * recoverage check-backup /srv/backups >> /var/log/recoverage-backup.log 2>&1; check_rc=$?; echo "check-backup rc=$check_rc" >> /var/log/recoverage-backup.log; test $check_rc -eq 0
15 5 1 * * recoverage verify-backups /srv/backups >> /var/log/recoverage-backup.log 2>&1; verify_rc=$?; echo "verify-backups rc=$verify_rc" >> /var/log/recoverage-backup.log; test $verify_rc -eq 0
```

These lines only alert because the scheduler surfaces a non-zero exit (or a
mail/log watch on the log). A job whose failure output is discarded still
fails silently however correct the command is: wire the cron daemon's mail,
a systemd `OnFailure=` unit, or an external dead-man's-switch (a heartbeat
the job pings only on success) to the same exit codes, and alert on a
missing heartbeat as loudly as on a non-zero one. The drill line above is
the same rule: its dated drill directory is removed only on success, so a
failed drill both exits non-zero and leaves evidence on disk.

`make backup-drill` (in `make all` and CI, so it runs on every merge) is the
synthetic counterpart: it builds the sample coverage in a scratch tree,
writes and verifies an archive there, drill-restores it into a fresh
directory and reads the restored set back through the coverage loader --
no operator archive to name, and no live `RECOVERAGE_SNAPSHOTS` selection
touched. See *Restore drills* below.

`check-backup` exits 1 when the backup directory does not exist, holds no
stamped archive -- and no explicit-`--to` archive to age by its manifest
`created` -- or its newest archive is older than `--max-age-hours`
(default 25, one missed nightly run plus an hour of slack). It also verifies
every stamped archive in the retention set before reporting fresh: age
alone let a corrupt or truncated archive -- including one a failed
`backup` verify left behind -- pass the monitor and then fail the restore,
and that includes the oldest retained archive, the recovery point a
logical-corruption restore reaches for -- a monitor that passes while it
is corrupt reports fresh backups with no usable recovery point. A mixed
directory (a stamped schedule plus an explicit rolling slot beside it)
also reads back every unstamped slot, so a corrupt `nightly.tar` fails the
daily monitor rather than only the weekly sweep or its own restore; the
slot's age is not the stamped arm's, so a fresh slot cannot mask an
overdue stamped set and an old sound slot beside a fresh stamped set
passes on verify alone. The
explicit-`--to` fallback reads only that newest archive back; it has no
retained set. A symlink
named like a stamped archive never counts as a backup. A schedule that
runs less often than daily passes its own `--max-age-hours`. Between
drills, run `recoverage verify /srv/backups/nightly.tar` to re-prove an
archive older runs wrote or that was copied to another volume; it writes
nothing, needs no `RECOVERAGE_SNAPSHOTS` selection, and names what the
archive left out (`Left out` on stderr, `left_out` in `--json`), recomputed
from the archived documents so a copied real export never re-proves as
self-contained. The weekly
`verify-backups` cron line above re-proves the whole retention set
independently of the daily freshness monitor, which now reads the same
set back: a corrupt archive fails a scheduled job with its own log line,
not only the monitor that happens to run first. A prune verifies every
survivor before deleting anything: deleting past a corrupt survivor
would discard the older archives that predate the corruption, the only
copies a restore from before it can use.

## Restore drills

Run a drill against a fresh directory, leaving the live source untouched.
The drill proves the archive restores, not merely that the file exists:
`restore-drill` verifies the archive in full, restores it into an empty
drill directory, and reads the restored set back through the coverage
loader the dashboard serves. It never reads or writes
`RECOVERAGE_SNAPSHOTS`, so it cannot point at the live directory by
mistake, and it refuses a drill directory that already holds files, so
a drill dirtied by a previous run reads as a hygiene error instead of
silently re-proving a stale set. A rerun of the *same* archive into the
same directory converges (the set already holds byte for byte), but
next month's drill restores a *different* archive, so reusing one
directory fails as dirty: the scheduled line above drills into a fresh
dated directory and removes it on success. On failure the drill copy
stays on disk for inspection; remove it by hand before the next run.

```bash
drill=$(mktemp -d)/snapshots
# 1. Re-prove the whole retention set before drilling one archive.
recoverage verify-backups /srv/backups
# 2. Drill-restore the archive into the fresh directory, timing it for
#    the RTO budget. `time` is a shell keyword in bash/sh but not in
#    every cron shell -- prefix with `command` where the consumer may
#    alias it, or wrap the line so a missing `time` fails the job rather
#    than silently skipping the drill.
time recoverage restore-drill /srv/backups/nightly.tar --into "$drill"
```

Record the archive, elapsed time and document count the drill prints,
then remove the drill copy after inspection. A successful `tar -tf`
alone does not exercise validation. Drill at least quarterly, and after
every backup-format or retention change: a restore never exercised is
a hypothesis. The drill's verdict also names the archive's `left_out`
set (`--json` carries it; text prints the same `Left out` lines as
`backup`), so a drill proves the scope the archive covers, not only
that its bytes landed: an archive whose referenced binary or source
tree moved since it was written still drills green on bytes alone,
and the named set is how an operator notices the drift.

### Logical corruption: restore order

A bad export or bad deploy that wrote plausible-but-wrong documents is the
corruption case, and there is no point-in-time replay: the archive is the
recovery point. Restore the **newest archive predating the corruption**
(the stamped set is the timeline; the rolling `--to` slot holds only the
latest and is the first thing a multi-hour bad run overwrites). Order is
fixed: stop writers/readers of the target directory, `verify` that
archive, `restore-drill` it into a fresh directory, serve the drill
directory and confirm the figures, then restore for real. Restoring
against a still-running writer reintroduces the corrupted build. If every
retained archive postdates the corruption, canonical
`rebrew-project.toml` + `src/` + `original/` remain and `regen`
re-derives coverage from them (RPO becomes the last good export, RTO the
re-export plus re-import).

### Incident access: the token is not in the backup

Restoring files is not the whole recovery: a `RECOVERAGE_TOKEN`-gated
dashboard stays locked (`401` everywhere) until the token is supplied
again, and the token is deliberately never in an archive, a document, or
health output. Before an incident, name where it lives outside the host
being recovered (vault, password manager, sealed envelope) and who can
retrieve it at night; likewise the offsite copy's credentials must not
live only on the instance they protect. Rotate the token after any
suspected compromise before re-exposing the restored service. An unset
token restores an unauthenticated dashboard — a stated acceptance, not a
default to drift into.

## Recovering without this tool

Archives are POSIX tar files containing flat members: the `coverage-<target>.toml` documents
and `manifest.json`. An archive an older release wrote may also hold the original binary a
document named (`originalDll`), flattened to its basename. Extract into an
offline snapshot directory. The manifest records each member’s size and
SHA256; verify those digests before serving restored data.

## What is deliberately not covered

Recoverage backup excludes canonical project metadata, source (including any
`metadata.paths.sourceRoot` tree), the original binary (`metadata.paths.originalDll`),
configuration, build output, caches, and the ops filestore/workspace above.
Back up those through their owning project or backend.
In particular the ops --filestore (RECOVERAGE_OPS_FILESTORE) is a durable
retained-object store owned by the Rebrew worker, not by this backup:
schedule it on its own host-level backup (it is the only recoverage-
adjacent state a dashboard restore does not recreate), and treat a
filestore on the same disk as the snapshots as one failure domain,
not two copies.
