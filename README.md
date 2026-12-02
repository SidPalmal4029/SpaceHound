# SpaceHound

Storage audit tool for Linux/Unix. Version 0.1

Copyright (c) 2026 Siddhakam Palmal <sidpalmal@gmail.com>. All rights reserved. See [LICENSE](LICENSE).

## Functions

| Mode | Changes files | Result |
|---|---|---|
| `--map` (default) | No | Size of every folder, inventory of every file, per-folder reports, integrity checks |
| `--clean` | Yes | Removes empty top-level folders and stale interrupted-transfer files |
| `--dupcheck` | No | Groups of files with identical content |
| `--all` | Yes | `--clean`, `--map` and `--dupcheck` |

All selected modes share one parallel scan of the location. Order of execution: clean, map, dupcheck.

## Requirements

- Linux. Other Unix systems are expected to work but are untested. Windows is not supported.
- Python 3.8 to 3.15. No required packages.
- Optional: `rich` or `tqdm` (progress display), `argcomplete` (tab completion).

## Installation

```bash
mkdir -p ~/bin
cp spacehound.py ~/bin/ && chmod +x ~/bin/spacehound.py      # ~/bin must be on PATH
pip install -U rich argcomplete                              # optional
echo 'eval "$(register-python-argcomplete spacehound.py)"' >> ~/.bashrc   # optional
```

## Usage

```
spacehound.py -d LOCATION [--map] [--clean] [--dupcheck] [--all] [-y]
```

| Option | Meaning |
|---|---|
| `-d`, `--dir LOCATION` | Folder to audit. Required. |
| `--map` | Map folders and files. Read-only. Default when no mode is given. |
| `--clean` | Remove empty top-level folders and stale temp files. |
| `--dupcheck` | Report duplicate files. Read-only. |
| `--all` | `--clean --map --dupcheck` |
| `-y`, `--yes` | Remove without confirmation. Only with `--clean` or `--all`. |
| `-V`, `--version` | Version and copyright. |
| `-h`, `--help` | Help. |

Abbreviated options are rejected (`--al` is an error, not `--all`).

## Modes

### --map

Read-only. Produces `REPORT.md`, `summary.tsv`, `folders.tsv`, `inventory.tsv.gz`, `folders/<name>.md`,
`integrity_issues.tsv`, `corrupted_folders.tsv`.

Integrity checks:

| Check | Files |
|---|---|
| Magic bytes | `.gz .tgz .bgz .bam .bz2 .xz .zst .zip .qza .qzv .7z .cram` |
| BGZF end-of-file marker (truncation) | `.bam`, BGZF-compressed `.gz` |
| xz footer (truncation) | `.xz` |
| Central directory readable | `.zip .qza .qzv` |
| Zero-byte data file | fastq, fasta, sam, bam/cram, sra, archives, other compressed files, database indexes, container images, qiime2 |
| Read errors | all paths (I/O errors, permission denied) |
| Broken symlinks | all symlinks |

Truncation of plain (non-BGZF) gzip files is not detected; this would require decompressing every file.

### --clean

Removes:

| Item | Condition |
|---|---|
| Top-level folder of LOCATION | Contains no files at any depth (only empty folders or stale temp files); it and every folder inside unchanged for 30 days or more |
| Temp file, at any depth (not hidden) | Name ends in `.part .partial .crdownload .download .incomplete .aspx .aspera-ckpt .sra.tmp .sralite.tmp`; unchanged for 7 days or more; one hard link |

Never removed:

- Empty folders below the top level. They are listed as `reported_only` in `cleaned.tsv`.
- Hidden files, hidden folders and their contents, `.git`, `.snakemake`, `anaconda3`, `miniforge3`, `miniconda3`, `.conda`,
  `conda-meta`, `site-packages`, `pkgs`, `envs`, `node_modules`, and everything inside them.
- Folders on other filesystems (mount points).
- The report and log folders of the current run.

Refused locations: `/`, `/bin`, `/boot`, `/dev`, `/etc`, `/lib`, `/lib32`, `/lib64`, `/opt`, `/proc`, `/root`,
`/run`, `/sbin`, `/srv`, `/sys`, `/tmp`, `/usr`, `/var`.

Confirmation:

| Situation | Behaviour |
|---|---|
| Terminal, no `-y` | Lists items, asks `[y/N]`. Ctrl-D or empty answer = no. |
| `-y` | Removes without asking. |
| No terminal (cron, nohup), no `-y` | Lists items only. |

Checks immediately before each removal:

- the path contains no symlink;
- a temp file has the same inode, size and modification time as at scan time;
- folders are removed with `rmdir`, which fails on a non-empty folder.

A failed check is logged as `FAILED` and the item is kept. Each removal is written to `cleaned.tsv` before
the next one starts. If `cleaned.tsv` cannot be written, cleaning stops.

### --dupcheck

Read-only. Only files of 1 MiB or more are compared.

1. Group files by size.
2. Hash 64 KiB at the start, middle and end of each candidate (BLAKE2b).
3. Hash the full content of the remaining candidates. Files larger than 256 MiB are hashed in pieces in parallel.

Hard links to the same file are not duplicates. A file that changes between the scan and hashing is left out
and listed as `changed_during_scan`. In `duplicates.tsv` the copy marked `first` is the first path alphabetically.

## Use cases

**Find what uses space**

```bash
spacehound.py -d ~
sort -t $'\t' -k3,3nr spacehound_*/folders.tsv | head -30 | cut -f1,4     # 30 largest folders
```

Start with `REPORT.md`, then `folders/<name>.md` for each large top-level folder.

**Preview a cleanup without removing anything**

```bash
spacehound.py -d ~ --clean          # answer N at the prompt
```

`cleaned.tsv` lists every candidate with status `found`.

**Clean interactively**

```bash
spacehound.py -d ~ --clean          # answer y
```

**Full unattended audit on a server**

```bash
nohup spacehound.py -d /mnt/data --all -y > spacehound.out 2>&1 &
watch -n 10 cat spacehound_tmp_*/status.txt        # live status from another terminal
```

**Find duplicates**

```bash
spacehound.py -d /mnt/data --dupcheck
awk -F'\t' 'NR>1 && $6=="first" {print $5"\t"$7}' spacehound_*/duplicates.tsv | sort -nr | head -20
```

The second command lists the 20 groups with the most reclaimable bytes.

**Check integrity after a data transfer**

```bash
spacehound.py -d /mnt/data/project
grep -E '^(io_error|bad_compressed|empty_data_file)' spacehound_*/integrity_issues.tsv
```

**Query the inventory**

```bash
# Files larger than 10 GiB
zcat spacehound_*/inventory.tsv.gz | awk -F'\t' 'NR>1 && $3 > 10*2^30 {print $3"\t"$1}' | sort -nr
# Files not modified since 2024
zcat spacehound_*/inventory.tsv.gz | awk -F'\t' 'NR>1 && $2=="file" && $5 < "2024-01-01"' | cut -f1,3,5
```

**Limit CPU use or priority**

```bash
taskset -c 0-15 spacehound.py -d /mnt/data              # 16 workers
nice -n 19 ionice -c3 spacehound.py -d /mnt/data        # lowest CPU and I/O priority
```

**Slurm job**

```bash
#!/bin/bash
#SBATCH --cpus-per-task=32
#SBATCH --time=24:00:00
python3 spacehound.py -d /mnt/data --map --dupcheck
```

Worker count follows the job's CPU allocation. Memory use scales with the number of folders and duplicate
candidates; the `END` block of `run.log` records the peak memory of a run.

## Output

Report folder: `./spacehound_<name>_<date>/` (home folder if the current folder is not writable).

| File | Content |
|---|---|
| `REPORT.md` | Summary of all modes; warnings if results are incomplete |
| `summary.tsv` | One row per top-level item |
| `folders.tsv` | Every folder with its total size |
| `inventory.tsv.gz` | Every file and symlink |
| `folders/<name>.md` | Report per top-level folder |
| `integrity_issues.tsv` | Every problem found |
| `corrupted_folders.tsv` | Problem counts per folder |
| `duplicates.tsv` | Duplicate groups |
| `cleaned.tsv` | Every clean candidate and its result |
| `run.log` | Merged log of all processes |
| `system_info.json` | System, hardware and storage details |
| `run_console.html` | Copy of the screen (rich display only) |

Columns:

| File | Columns |
|---|---|
| `summary.tsv` | name, kind, bytes, size, pct, files, dirs, main_owner, newest_mtime, old_bytes, old_pct, top_type, issues, report |
| `folders.tsv` | folder, depth, size_bytes, size, files, pct_of_location |
| `inventory.tsv.gz` | path, type, size_bytes, disk_bytes, modified, owner, hard_links, symlink_target |
| `duplicates.tsv` | group, size_bytes, size, copies, reclaimable_bytes, role, path |
| `integrity_issues.tsv` | category, description, path, detail |
| `corrupted_folders.tsv` | folder, total, one column per category |
| `cleaned.tsv` | action, status, path, size_bytes, detail |

- Paths in `inventory.tsv.gz` and `summary.tsv` are relative to LOCATION; all other files use absolute paths.
- Tab, newline, carriage return and backslash in names are written as `\t`, `\n`, `\r`, `\\`. Invalid UTF-8 bytes
  are written as `\udcNN` (NN = byte value in hex).
- Sizes are disk usage (allocated blocks), as reported by `du`. `size_bytes` in the inventory is the apparent size.
- `old_bytes`: files not modified for 365 days or more.

`cleaned.tsv` values:

| action | status |
|---|---|
| `delete_temp_file`, `remove_empty_folder` | `removed`, `FAILED`, `found` (not removed) |
| `remove_top_folder` | `kept_recent` (empty, changed within 30 days) |
| `empty_folder_inside` | `reported_only` |

Problem categories (`integrity_issues.tsv`):

| Category | Meaning |
|---|---|
| `io_error` | I/O or filesystem error: possible disk or filesystem corruption |
| `bad_compressed` | Compressed file failed a check: corrupt or truncated |
| `scan_incomplete` | Part of the location was not scanned |
| `fs_loop` | Bind mount of a parent folder; not followed |
| `permission_denied` | Not readable by the current user |
| `unreadable` | Other read error (path too long, etc.) |
| `changed_during_scan` | File changed while being hashed; excluded from duplicates |
| `empty_data_file` | Zero-byte data file |
| `partial_download` | Temp / interrupted-transfer file |
| `broken_symlink` | Symlink target missing |
| `vanished` | Deleted by another program during the scan; not a fault |

## Logging and monitoring

During a run: `./spacehound_tmp_<date>_<pid>/`

| File | Writer |
|---|---|
| `main.log` | Main process |
| `monitor.log` | Monitor thread |
| `worker_<pid>.log` | Each worker process |
| `status.txt` | Monitor; replaced every 10 s |
| `system_info.json` | Main process, before the scan |

- Each writer appends to its own file, one write per record.
- At the end of the run, including after an error or interruption, the logs are merged in time order into
  `run.log` in the report folder, and the temporary folder is removed. If the merge fails, the temporary folder
  is kept.
- Log line format: `UTC timestamp | level | writer | message`.

| Level | Content |
|---|---|
| `INFO`, `WARN`, `ERROR` | Messages, including everything shown on screen |
| `ASK` | Confirmation question and answer |
| `BEAT` | Monitor record every 10 s |
| `STALL` | Monitor record with no progress for 120 s or more |
| `FINAL` | Last monitor record |
| `END` | End time, duration, exit code, CPU time, peak memory, results, files written |

Recorded before the scan: hostname, OS, kernel, CPU model, sockets, cores, usable CPUs, cgroup CPU quota, memory,
cgroup memory limit, resource limits, Python version and packages, selected environment variables (scheduler
job IDs, locale, conda/virtualenv). For LOCATION, the report folder and the log folder: filesystem type, source
device, mount point and options, size, free space, inodes, block device model, SSD or HDD, network filesystem,
filesystems mounted inside.

Monitor record: elapsed time, phase, progress, rate, time since last progress, tasks in the pool, oldest
unfinished task and its folder, main process memory, free system memory, load average. With no progress for
120 s, a warning is shown and repeated every 5 minutes.

Display: `rich` if installed and the terminal is UTF-8; otherwise `tqdm` if installed; otherwise one status
line redrawn in place. When output is not a terminal (log file, pipe), a status line is printed every 30 s.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Completed |
| 3 | Completed, results incomplete: part of LOCATION not scanned, inventory incomplete, or a clean step failed. See `REPORT.md`. |
| 1 | Error |
| 2 | Invalid command line |
| 130 / 143 / 129 | Stopped by SIGINT (Ctrl-C) / SIGTERM / SIGHUP |

On SIGINT, SIGTERM or SIGHUP the workers are stopped, no reports are written, and `run.log` is written. If the
main process is killed with SIGKILL, the workers exit automatically (Linux).

## Fixed settings

| Setting | Value |
|---|---|
| Worker processes | CPUs usable by the process (affinity, cgroup quota) |
| Empty top-level folder age | 30 days |
| Temp file age | 7 days |
| "Old" file threshold | 365 days |
| Minimum file size for duplicates | 1 MiB |
| Hash piece size | 256 MiB |
| Monitor interval | 10 s |
| No-progress warning | 120 s |
| Minimum free space for reports | 64 MiB (warning below 1 GiB) |

## Scan behaviour

- Other filesystems mounted inside LOCATION are not scanned (as `du -x`); they are listed in the reports.
- Symlinks are recorded, not followed.
- A file with several hard links is counted once.
- File contents are read with `O_NOATIME` where permitted, so file access times are not changed.
- The report and log folders are excluded when they lie inside LOCATION.

## Limitations

- A hung network mount (e.g. NFS with an unreachable server) blocks any process that reads it. The monitor
  reports no progress and the folder of the oldest task; the stuck worker cannot be interrupted.
- `--clean` identifies temp files by name. A data file with one of the listed suffixes, unchanged for 7 days,
  is removed after confirmation (immediately with `-y`). Review the list before confirming.
- Listing a folder can update its access time (at most once a day with the usual `relatime` mount option).
- Main process memory grows with the number of folders and duplicate candidates.
- Plain gzip truncation is not detected (see `--map`).

## Troubleshooting

| Symptom | Cause | Action |
|---|---|---|
| Warning "no progress for …" | Slow or unresponsive storage | Check the folder named in the warning or in `status.txt` (e.g. `ls` it from another terminal) |
| Exit code 3 | Part of the location not scanned, or a clean step failed | See the warning block in `REPORT.md`, `integrity_issues.tsv`, `cleaned.tsv` |
| "only … free where the reports would go" | Less than 64 MiB free in the current folder | Run from a folder with free space |
| Many `permission_denied` entries | Files of other users | Run as their owner, or as root (with `--clean`, root can remove items of any user) |
| No progress bar | Output is not a terminal, or no display package | Status lines every 30 s; install `rich` or `tqdm` |
| Tab completion does nothing | `argcomplete` missing or old, or script not on PATH | `pip install -U argcomplete`; check the `~/.bashrc` line; open a new shell |
| `--clean` lists items but removes nothing | No terminal and no `-y` | Add `-y`, or run in a terminal |

## Tests

`spacehound_tests.tar.gz` contains the test suite (25 tests). Extract it next to `spacehound.py`:

```bash
tar xzf spacehound_tests.tar.gz
python3 tests/suite.py --python $(which python3) --name local
```

Tests that need root (bind mounts, small RAM disks) or the `nobody` account are skipped otherwise.
`AUDIT.md` lists the audit findings, the fixes and the test results for Python 3.8 to 3.15.

## License

Copyright (c) 2026 Siddhakam Palmal. All rights reserved. Use, copying, modification and distribution require
written permission. Contact: sidpalmal@gmail.com. See [LICENSE](LICENSE).
