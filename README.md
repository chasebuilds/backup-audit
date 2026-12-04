# backup-audit

**Would our backups actually save us?** An offline backup verification and policy auditor for small
offices. It hashes what is really on disk or inside an archive, and checks what the backup plan
*says* against 3-2-1-1-0, recovery objectives, retention math, restore testing, encryption, single
points of failure and ransomware reach.

Python 3.11+, standard library only, no network calls.

![HTML report, overview](docs/report-overview.png)

| Timeline of GFS restore points | Policy scorecard |
|---|---|
| ![timeline](docs/report-timeline.png) | ![scorecard](docs/report-scorecard.png) |

## What it does

**Manifests and integrity**
- `manifest` walks a tree and records size, mtime and SHA-256 for every file, streamed in 1 MB
  chunks so memory stays flat on any file size.
- A directory Merkle tree sits over the sorted POSIX paths. Two manifests are compared by descending
  only into folders whose hashes differ, so one changed file in a big tree is found after opening a
  handful of folders. The tree hashes content only: copying with new mtimes keeps the same root.
- Symlinks and Windows junctions are recorded with their target and not followed (`--follow-symlinks`
  follows them and skips directory loops).
- Restore hazards: names that differ only in Unicode normalization (NFC vs NFD), names that differ
  only by case (they collapse on Windows and default macOS volumes), paths long enough to break a
  restore under the 260-character Windows limit, and names Windows cannot store (`aux.txt`, `a:b`).
  Long paths are read through the `\\?\` prefix on Windows.

**Verify a copy or extracted backup**: `verify` reports missing, extra, changed and truncated files,
and **silent corruption**: same size, same mtime, different SHA-256. That is the bit-rot case a
size-and-date check calls fine. `--fast` does the size-and-date check anyway, and the eval shows
exactly what it misses.

**Verify archives without extracting**: `verify-archive` streams every member of a zip or tar (plain,
gz, bz2, xz) through SHA-256 using only the stdlib. Members that would write outside the restore
folder are flagged as dangerous and never read: zip-slip (`../`), absolute paths, drive letters,
symlinks and hard links that escape. A truncated archive, a zip CRC failure and duplicate member
names are reported too. A shared leading folder (`office/...`) is detected and stripped.

**Policy audit**: `audit` reads a TOML inventory of jobs (sources, destinations with media type,
location and immutability, schedule, retention, last successes, encryption, last restore test) and
checks the rules in the table below. Each finding has an id, a severity, a plain explanation and a
fix hint.

**Retention math**: `retention` simulates a grandfather-father-son schedule and lists which restore
points exist on a given date, then answers questions like "can we restore the end of last quarter?"
(exact, only from an older point, or not at all).

**Restore drills**: `drill plan` picks a seeded random sample weighted by importance (folder and file
type) and age, and writes a checklist with expected hashes. After the restore, `drill verify` checks
every file.

**Output**: text, JSON, SARIF 2.1.0, and a self-contained frosted-glass HTML report (scorecard per job,
an inline-SVG restore-point timeline, verify diffs and the drill checklist; no external requests).

## Install

```bash
python -m pip install .            # or: pip install -e ".[dev]" for tests and ruff
backup-audit --help                # also: python -m backup_audit
```

## Try it on synthetic data

```bash
backup-audit generate demo/        # fake office tree, clean and faulty backups, hostile archives,
                                   # an inventory with policy gaps, a drill plan and report.html
```

`generate` writes about 13 MB with `--size small` (2 MB of source files plus copies and archives),
about 60 MB with `--size modest`. It never reads anything outside the folder it creates.

## Usage

```bash
# 1. Take a manifest of the live data
backup-audit manifest /srv/office -o office.manifest.json

# 2. Check a copied or extracted backup against it
backup-audit verify office.manifest.json /mnt/backup/office
backup-audit verify office.manifest.json /mnt/backup/office --format sarif -o verify.sarif

# 3. Check an archive in place, nothing is extracted
backup-audit verify-archive office.manifest.json nightly.tar.xz
backup-audit verify-archive office.manifest.json export.zip --partial   # archive holds a subset

# 4. Audit the plan
backup-audit audit inventory.toml
backup-audit audit inventory.toml --format html -o report.html \
    --include-verify verify.json --include-drill drill.json --manifest office.manifest.json

# 5. Retention questions
backup-audit retention inventory.toml --job fileserver --target end-of-last-quarter --target 90d
backup-audit retention --gfs 7,4,12,3 --first 2024-01-01 --on 2026-11-30 --target 2026-06-30

# 6. Restore drill
backup-audit drill plan office.manifest.json -n 12 --seed 2026 -o drill.json
backup-audit drill verify drill.json ./restored
```

Exit codes: `0` clean, `1` findings at or above `--fail-on` (default `medium` for verify, `high` for
audit; `never` turns it off), `2` bad input.

### Inventory format

```toml
[org]
name = "Example office"
as_of = 2026-11-30T12:00:00Z          # optional; defaults to now

[[job]]
id = "fileserver"
source = "fs01:/shares/office"
source_host = "fs01"                  # used for copy-on-source and ransomware-reach checks
importance = "critical"               # critical jobs need a restore test every 90 days, others 180
schedule = "daily"                    # hourly, daily, weekly, monthly, "4h", "2d" or hours
rpo_hours = 24
rto_hours = 8
estimated_restore_hours = 5           # measured in your last drill
encrypted = true                      # default for destinations that do not say
last_restore_test = 2026-10-15
first_backup = 2023-01-01
restore_targets = ["end-of-last-month", "end-of-last-quarter", "end-of-last-year", "90d"]
retention = { daily = 14, weekly = 8, monthly = 12, yearly = 3 }

  [[job.destination]]
  id = "cloud-locked"
  device = "cloud-bucket-a"           # two destinations on one device count as one copy
  media = "cloud-object"              # disk, nas, ssd, removable, tape, cloud-object, optical
  location = "cloud"                  # onsite, offsite, cloud
  immutable = true
  offline = false
  writable_from_source = true
  last_success = 2026-11-30T04:05:00Z
  last_verify_errors = 0
```

How the 3-2-1-1-0 counts work: copies are production plus distinct backup devices that are not the
source host and have succeeded at least once. Media types count production too, and `disk`, `nas`
and `ssd` are one type. Cloud counts as offsite.

GFS model used by the simulator: one backup per run day; dailies keep the newest N backups, weeklies
the newest N taken on the weekly day (Sunday by default), monthlies the last backup of each
completed month, yearlies the last backup of each completed year.

## Policy rules

Citations stay general on purpose: the 3-2-1 rule, CISA guidance on offline and immutable backups,
and NIST SP 800-34 (contingency planning).

| ID | Name | Severity | What it means | Fix hint |
| BA100 | no-destinations | critical | The job has no backup destinations. | Add at least two destinations on separate devices, one of them offsite. |
| BA101 | fewer-than-three-copies | high | Fewer than three copies exist (production plus backups on distinct devices). | Add a backup destination on a device that holds no other copy. |
| BA102 | single-media-type | medium | Every copy sits on the same kind of media. | Put one copy on a different media type: cloud object storage, tape or rotated removable disk. |
| BA103 | no-offsite-copy | high | No copy is stored offsite or in the cloud. | Send one copy to another building or a cloud region away from the office. |
| BA104 | no-immutable-or-offline-copy | high | No copy is immutable or offline (the extra 1 in 3-2-1-1-0). | Turn on object lock or WORM retention, or rotate a disk or tape that is unplugged between runs. |
| BA105 | verify-errors | high | The last verification reported errors (the 0 in 3-2-1-1-0). | Find the cause, re-run the backup and verify until the error count is zero. |
| BA106 | verify-unknown | medium | No verification result is recorded for a destination. | Schedule a verify pass after each backup and record its error count. |
| BA107 | never-succeeded | critical | A destination has no recorded successful backup. | Check the job log; a destination that never succeeded is not a copy. |
| BA201 | schedule-exceeds-rpo | high | The backup interval is longer than the recovery point objective. | Run the job at least as often as the RPO, or agree a longer RPO with the business. |
| BA202 | rpo-breached | critical | The newest successful backup is older than the RPO right now. | Fix the failing job today; data written since the last success is unprotected. |
| BA203 | destination-stale | medium | One destination stopped receiving backups while others continue. | Check that destination's credentials, space and network path. |
| BA204 | rto-exceeded | high | The estimated or measured restore time is longer than the RTO. | Keep a faster local copy, restore critical data first, or agree a longer RTO. |
| BA205 | rto-unmeasured | low | No restore time has been measured, so the RTO is a guess. | Time the next restore drill and record it as estimated_restore_hours. |
| BA301 | restore-point-missing | high | No restore point exists at or before a required point in time. | Add or lengthen a monthly or yearly tier so that point is kept. |
| BA302 | restore-point-drift | medium | A required point in time can only be restored from an older backup. | Keep a monthly tier so month and quarter ends are restorable exactly. |
| BA303 | no-retention-policy | medium | No retention policy is declared for the job. | Declare daily, weekly, monthly and yearly counts so restore points can be checked. |
| BA401 | restore-never-tested | high | No restore test has ever been recorded. | Run a restore drill (backup-audit drill plan) and record the date. |
| BA402 | restore-test-stale | medium | The last restore test is older than the allowed age. | Repeat the restore drill; untested backups often fail when needed. |
| BA501 | unencrypted-offsite | high | An offsite or cloud copy is not encrypted. | Encrypt the backup before it leaves the building and keep the key somewhere that survives a disaster. |
| BA502 | unencrypted-onsite | low | An onsite copy is not encrypted. | Encrypt local backups too, especially removable media. |
| BA601 | shared-device | high | Two destinations live on the same device, so they are one copy. | Move one destination to separate hardware. |
| BA602 | copy-on-source-host | high | A destination sits on the same host as the source data. | Store backups on a different machine; losing the host loses both. |
| BA701 | ransomware-reachable | critical | Every destination is writable from the source host and none is offline or immutable. | Make one copy unreachable from the source: object lock, a pull-based backup server, or offline media. |

Verify and restore-hazard rules (used in verify output and SARIF):

| ID | Name | Severity | What it means | Fix hint |
| VF001 | missing-file | high | A file in the manifest is missing from the copy. | Re-run the backup and check its include and exclude rules. |
| VF002 | changed-file | medium | A file's content differs from the manifest. | Confirm the change was expected; otherwise restore it from an older point. |
| VF003 | truncated-file | high | A file in the copy is shorter than the original. | Check for full disks or interrupted transfers, then re-copy the file. |
| VF004 | silent-corruption | critical | Same size and timestamp but a different SHA-256: bit rot or silent corruption. | Replace the copy from a good source and check the storage device's health. |
| VF005 | extra-file | low | The copy holds a file that is not in the manifest. | Usually harmless; check it is not left over from a failed or foreign job. |
| VF006 | type-changed | medium | A path changed type (file versus symlink). | Check whether the backup tool follows or stores symlinks. |
| VF007 | normalization-mismatch | medium | The copy stores the name in a different Unicode normalization (NFC versus NFD). | Restore tools may not find the file by its original name; rename it or pin the normalization. |
| VF008 | unreadable | high | A file or archive member could not be read. | Check permissions, encryption or media errors on that item. |
| VF009 | archive-error | high | The archive is truncated or corrupt. | Re-create the archive; members after the damage cannot be restored. |
| VF010 | dangerous-member | critical | An archive member would write outside the restore folder (zip-slip, absolute path or escaping link). | Do not extract this archive with a naive tool; rebuild it from a trusted source. |
| MH001 | unicode-collision | medium | Two paths differ only in Unicode normalization. | Rename one; macOS and many sync tools treat them as the same file. |
| MH002 | case-collision | medium | Two paths differ only by letter case. | Rename one; Windows and default macOS volumes keep only one of them on restore. |
| MH003 | long-path | low | A path is long enough to break restores on Windows. | Shorten folder names or restore near the drive root. |
| MH004 | windows-invalid-name | low | A name is reserved or has characters Windows cannot store. | Rename it before you need to restore to Windows. |
| MH005 | symlink-not-followed | info | Symlinks were recorded, not followed. | Back up the link targets separately if they matter. |
| MH006 | duplicate-member | medium | An archive holds the same member name more than once. | Extraction keeps only the last one; rebuild the archive. |
| MH007 | special-file | info | A device, socket or FIFO was skipped. | These are not data; nothing to do unless the backup tool chokes on them. |

## Eval

`eval/run_eval.py` generates a fake office tree per seed (420 files, about 10 MB), injects faults of
each type and checks what is found. **The data is synthetic.** The faults and the detector were
written by the same project, so 100% here shows the checks do what they claim on known faults, not
how often real backups fail or how a real backup tool corrupts data.

Seeds 11, 22, 33, 20 faults of each type per seed. Python 3.14.3 on Windows. Reproduce with `py -3.14 eval/run_eval.py`.

## Detection by fault type

"Exact" means the fault was reported under the right kind (for example a bit flip as
`silent_corruption`); "any" means the path was reported at all.

| Fault | Injected | Exact | Exact rate | Any rate |
|---|---:|---:|---:|---:|
| tree: bit_flip | 60 | 60 | 100% | 100% |
| tree: truncation | 60 | 60 | 100% | 100% |
| tree: missing | 60 | 60 | 100% | 100% |
| tree: extra | 60 | 60 | 100% | 100% |
| tree --fast: bit_flip | 60 | 0 | 0% | 0% |
| tree --fast: truncation | 60 | 60 | 100% | 100% |
| tree --fast: missing | 60 | 60 | 100% | 100% |
| tree --fast: extra | 60 | 60 | 100% | 100% |
| zip: bit_flip | 60 | 60 | 100% | 100% |
| zip: truncation | 60 | 60 | 100% | 100% |
| zip: missing | 60 | 60 | 100% | 100% |
| zip: extra | 60 | 60 | 100% | 100% |
| tar.xz: bit_flip | 60 | 60 | 100% | 100% |
| tar.xz: truncation | 60 | 60 | 100% | 100% |
| tar.xz: missing | 60 | 60 | 100% | 100% |
| tar.xz: extra | 60 | 60 | 100% | 100% |
| tar member: bit_flip | 60 | 60 | 100% | 100% |
| unicode NFC/NFD twin (disk) | 60 | 60 | 100% | 100% |
| case collision pair (zip) | 60 | 60 | 100% | 100% |
| zip-slip / absolute member (zip) | 72 | 72 | 100% | 100% |
| traversal / escaping link (tar) | 60 | 60 | 100% | 100% |

`tree --fast` compares size and mtime only. It misses every same-size, same-mtime bit flip,
which is why the default mode hashes every byte.

False positives: 0 unexpected findings across clean trees, clean zips, clean tar.gz files, untouched
files in faulty copies, and safe members of the hostile archives.

| Measurement | MB/s |
|---|---:|
| manifest_first_pass | 7.0 |
| manifest_repeat | 65.4 |
| verify_tar_gz | 181.9 |
| hash_32mb_file | 1098.6 |

Throughput medians from one Windows machine with a warm page cache. The first scan of freshly written
small files is slow because of per-file open cost (most likely antivirus on first open), not hashing.
Full details: [eval/results.md](eval/results.md).

## Limits

- **No cloud API calls.** The inventory is self-reported. If it says a bucket is immutable, the audit
  believes it.
- **No VSS or snapshot integration.** Manifests of open files (databases, mail stores) can catch them
  mid-write; take the manifest from a snapshot or a quiesced copy.
- **It cannot prove a copy is offline or immutable.** It only checks what is declared.
- **It does not replace a real restore test.** The drill planner helps you run one; a verified hash
  says the bytes came back, not that the application opens them.
- Archive verification covers zip and tar (gz, bz2, xz). Encrypted zip members, 7z, rar and vendor
  backup formats are not read.
- mtimes are compared with a 2-second tolerance (FAT and zip resolution). Zip stores local time, so a
  zip made in another time zone shows timestamp changes; content checks are unaffected.
- The GFS simulator assumes one backup per run day and calendar-month and calendar-year boundaries.

## Development

```bash
python -m pip install -e ".[dev]"
python -m ruff check .
python -m pytest -q
python eval/run_eval.py
```

CI runs ruff and pytest on Ubuntu and Windows with Python 3.11 and 3.14. Symlink tests skip where the
OS does not allow creating symlinks (common on Windows without developer mode).

## License

MIT, see [LICENSE](LICENSE).
