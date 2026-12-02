#!/usr/bin/env python3
# PYTHON_ARGCOMPLETE_OK
# spacehound - storage audit tool
# Copyright (c) 2026 Siddhakam Palmal <sidpalmal@gmail.com>. All rights reserved.
# Use, copying, modification and distribution require written permission. See LICENSE.
"""
spacehound: storage audit for Linux/Unix. Maps disk usage, removes empty folders and stale
transfer files, finds duplicate files, checks compressed files for corruption.

Examples:
  spacehound.py -d /home/user                  map (default mode)
  spacehound.py -d /home/user --clean          remove empty top-level folders and stale temp files
  spacehound.py -d /mnt/data --dupcheck        report duplicate files
  spacehound.py -d /mnt/data --all -y          all modes, no confirmation prompt

Modes run in the order clean, map, dupcheck, over one shared parallel scan.
  --map       Read-only. Folder sizes, file inventory, per-folder reports, integrity checks.
  --clean     Removes:
                - top-level folders of LOCATION with no files inside, unchanged >= 30 days
                - temp files unchanged >= 7 days: *.part *.partial *.crdownload *.download
                  *.incomplete *.aspx *.aspera-ckpt *.sra.tmp *.sralite.tmp
              Empty folders below the top level are reported, not removed. Hidden files and
              folders, .git and conda/env folders are never touched. Asks for confirmation; -y skips it.
              Without a terminal and without -y, only lists.
  --dupcheck  Read-only. Files >= 1 MiB with identical content (BLAKE2b over the full file).
  --all       --clean --map --dupcheck.

Output:      ./spacehound_<name>_<date>/   REPORT.md, TSV tables, run.log, system_info.json
Live status: ./spacehound_tmp_<date>_<pid>/status.txt (during the run)
Exit codes:  0 ok | 3 ok, results incomplete | 1 error | 2 usage error |
             130 / 143 / 129 interrupted by SIGINT / SIGTERM / SIGHUP

Requires Python >= 3.8 on Linux/Unix. Optional: rich or tqdm (progress display), argcomplete
(tab completion). Full guide: README.md.

Copyright (c) 2026 Siddhakam Palmal <sidpalmal@gmail.com>. All rights reserved. See LICENSE.
"""
import sys

if sys.version_info < (3, 8):
    sys.exit("spacehound.py needs Python 3.8 or newer (this is %s)." % sys.version.split()[0])

import os

if os.name != "posix":
    sys.exit("spacehound.py runs on Linux and other Unix systems only.")

import argparse
import collections
import contextlib
import errno
import gzip
import hashlib
import heapq
import io
import json
import multiprocessing
import platform
import pwd
import re
import shutil
import signal
import stat
import threading
import time
import traceback
import zipfile
from concurrent.futures import ProcessPoolExecutor, wait, FIRST_COMPLETED
from concurrent.futures.process import BrokenProcessPool

try:
    import argcomplete
    from argcomplete.completers import DirectoriesCompleter
except Exception:  # optional
    argcomplete = None

VERSION = "3.1"
COPYRIGHT = "Copyright (c) 2026 Siddhakam Palmal <sidpalmal@gmail.com>. All rights reserved."


# ---- settings
def usable_cpus():
    """Usable CPUs: scheduler affinity, capped by cgroup v2/v1 CPU quota."""
    try:
        n = len(os.sched_getaffinity(0))
    except (AttributeError, OSError):
        n = os.cpu_count() or 1
    try:                                                    # cgroup v2
        with open("/sys/fs/cgroup/cpu.max") as fh:
            quota, period = fh.read().split()[:2]
        if quota != "max" and int(period) > 0:
            n = min(n, max(1, -(-int(quota) // int(period))))
    except (OSError, ValueError):
        pass
    try:                                                    # cgroup v1
        with open("/sys/fs/cgroup/cpu/cpu.cfs_quota_us") as fh:
            quota = int(fh.read())
        with open("/sys/fs/cgroup/cpu/cpu.cfs_period_us") as fh:
            period = int(fh.read())
        if quota > 0 and period > 0:
            n = min(n, max(1, -(-quota // period)))
    except (OSError, ValueError):
        pass
    return max(1, n)


WORKERS = usable_cpus()
EMPTY_DIR_MIN_AGE_DAYS = 30
TEMP_FILE_MIN_AGE_DAYS = 7
OLD_DAYS = 365
DUP_MIN_SIZE = 1 << 20           # 1 MiB
CHUNK = 256 << 20  # hash piece size
SAMPLE = 64 << 10
READ_BLOCK = 8 << 20
WALK_BUDGET = 20000  # entries per walk task
WALK_SPLIT = 8
INFLIGHT = WORKERS * 2  # max tasks queued in the pool
TOPN = 25
REPORT_ROWS = 200  # REPORT.md table rows
STATUS_EVERY = 30  # s, non-TTY status interval
MIN_FREE_FOR_REPORTS = 64 << 20
WARN_FREE_FOR_REPORTS = 1 << 30
DIRECT = "(files directly in this folder)"

PROTECT_NAMES = {".git", ".snakemake", "anaconda3", "miniforge3", "miniconda3", ".conda",
                 "conda-meta", "site-packages", "pkgs", "envs", "node_modules"}
PROTECTED_ROOTS = {"/", "/bin", "/boot", "/dev", "/etc", "/lib", "/lib32", "/lib64", "/opt",
                   "/proc", "/root", "/run", "/sbin", "/srv", "/sys", "/usr", "/var", "/tmp"}
TEMP_SUFFIXES = (".part", ".partial", ".crdownload", ".download", ".incomplete",
                 ".aspx", ".aspera-ckpt", ".sra.tmp", ".sralite.tmp")
BGZF_EOF = bytes.fromhex("1f8b08040000000000ff0600424302001b0003000000000000000000")
IO_ERRNOS = {errno.EIO, errno.EBADMSG, errno.ESTALE, getattr(errno, "EUCLEAN", 117)}
GONE_ERRNOS = {errno.ENOENT, errno.ENOTDIR}
O_NOATIME = getattr(os, "O_NOATIME", 0)
O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)

TYPE_RULES = [
    ("fastq (uncompressed)", (".fastq", ".fq")),
    ("fastq (compressed)", (".fastq.gz", ".fq.gz", ".fastq.bz2", ".fq.bz2", ".fastq.zst")),
    ("sam", (".sam",)),
    ("bam/cram", (".bam", ".cram", ".bai", ".crai", ".csi")),
    ("fasta (uncompressed)", (".fa", ".fasta", ".fna", ".faa", ".ffn", ".fas", ".frn", ".contigs")),
    ("fasta (compressed)", (".fa.gz", ".fasta.gz", ".fna.gz", ".faa.gz")),
    ("sra", (".sra", ".sralite")),
    ("database index", (".dmnd", ".k2d", ".nsq", ".nin", ".nhr", ".psq", ".pin", ".phr",
                        ".nal", ".pal", ".ndb", ".pdb", ".h3m", ".h3f", ".h3p", ".h3i")),
    ("archives", (".tar.gz", ".tgz", ".tar", ".zip", ".7z", ".tar.bz2", ".tar.xz", ".rar")),
    ("other compressed", (".gz", ".bz2", ".xz", ".zst")),
    ("container images", (".sif", ".simg", ".img")),
    ("conda/python packages", (".conda", ".whl", ".pyc")),
    ("tables/text", (".tsv", ".csv", ".txt", ".tab", ".out", ".log", ".json", ".jsonl", ".xml",
                     ".gff", ".gff3", ".gbk", ".gbff")),
    ("alignment/tree", (".aln", ".phy", ".nwk", ".tre", ".treefile")),
    ("qiime2", (".qza", ".qzv")),
]
DATA_LABELS = {"fastq (uncompressed)", "fastq (compressed)", "sam", "bam/cram", "fasta (uncompressed)",
               "fasta (compressed)", "sra", "database index", "archives", "other compressed",
               "container images", "qiime2"}

ISSUE_LABELS = collections.OrderedDict([
    ("io_error", "I/O or filesystem error (possible disk/filesystem corruption)"),
    ("bad_compressed", "Compressed file failed check (corrupt or truncated)"),
    ("scan_incomplete", "Part of the tree was NOT scanned (internal error)"),
    ("fs_loop", "Filesystem loop (a bind mount of a parent folder); not followed"),
    ("permission_denied", "Permission denied (contents not scanned)"),
    ("unreadable", "Unreadable (other error)"),
    ("changed_during_scan", "File changed while being read (left out of the duplicate check)"),
    ("empty_data_file", "Zero-byte data file"),
    ("partial_download", "Interrupted-transfer temp file (--clean removes these after 7 days)"),
    ("broken_symlink", "Broken symlink (target missing)"),
    ("vanished", "Deleted by another program during the scan (not a fault)"),
])
ISSUE_ORDER = {k: i for i, k in enumerate(ISSUE_LABELS)}
INCOMPLETE_CATEGORIES = {"scan_incomplete"}


# ---- helpers
def ftype(name):
    low = name.lower()
    for label, sufs in TYPE_RULES:
        if low.endswith(sufs):
            return label
    return "other"


def integrity_kind(name):
    low = name.lower()
    if low.endswith(".bam"):
        return "bam"
    if low.endswith((".gz", ".tgz", ".bgz")):
        return "gzip"
    if low.endswith(".bz2"):
        return "bz2"
    if low.endswith(".xz"):
        return "xz"
    if low.endswith(".zst"):
        return "zstd"
    if low.endswith((".zip", ".qza", ".qzv")):
        return "zip"
    if low.endswith(".7z"):
        return "7z"
    if low.endswith(".cram"):
        return "cram"
    return None


def classify_oserror(e):
    if e.errno in IO_ERRNOS:
        return "io_error"
    if e.errno in (errno.EACCES, errno.EPERM):
        return "permission_denied"
    if e.errno in GONE_ERRNOS:
        return "vanished"
    return "unreadable"


def err_text(e):
    hint = ""
    if e.errno in (errno.ENAMETOOLONG, errno.ELOOP):
        hint = "; path too long or looping (possible filesystem loop)"
    return "%s (errno %s %s)%s" % (e.strerror or e, e.errno, errno.errorcode.get(e.errno, "?"), hint)


def disk_bytes(st):
    blocks = getattr(st, "st_blocks", None)
    return blocks * 512 if blocks is not None else st.st_size


def fmt_time(ts, fmt="%Y-%m-%d %H:%M"):
    if ts is None:
        return "-"
    try:
        return time.strftime(fmt, time.localtime(ts))
    except (OverflowError, OSError, ValueError):
        return "invalid-time(%s)" % ts


def day(ts):
    return fmt_time(ts, "%Y-%m-%d")


def human(n):
    n = float(n)
    for unit in ("B", "K", "M", "G", "T", "P"):
        if abs(n) < 1024 or unit == "P":
            return ("%.0f%s" % (n, unit)) if unit == "B" else ("%.1f%s" % (n, unit))
        n /= 1024


_UNAME = {}


def uname(uid):
    if uid not in _UNAME:
        try:
            _UNAME[uid] = pwd.getpwuid(uid).pw_name
        except (KeyError, OverflowError):
            _UNAME[uid] = "uid%d" % uid
    return _UNAME[uid]


def disp(s):
    return str(s).encode("utf-8", "backslashreplace").decode("utf-8")


def tsv(s):
    return disp(s).replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n").replace("\r", "\\r")


def md(s):
    return disp(s).replace("|", "\\|").replace("\n", "\\n").replace("\t", "\\t").replace("\r", "\\r")


def safe_name(name):
    s = re.sub(r"[^A-Za-z0-9._+-]", "_", disp(name))
    return ("_" + s) if s.startswith((".", "-")) or not s else s


def pct(a, b):
    return "%.1f%%" % (100.0 * a / b) if b else "-"


def outfile(path):
    return open(path, "w", encoding="utf-8", errors="backslashreplace")


def split_rel(rel):
    parts = rel.split("/", 2)
    return (parts[0], DIRECT) if len(parts) == 1 else (parts[0], parts[1])


def parent_of(rel):
    return rel.rsplit("/", 1)[0] if "/" in rel else ""


def split_list(items, k):
    k = max(1, min(k, len(items)))
    return [items[i::k] for i in range(k)]


class Changed(Exception):
    """File differs from the scan (inode, size or mtime)."""


def open_ro(path):
    """Read-only open; O_NOATIME when permitted."""
    flags = os.O_RDONLY | O_CLOEXEC
    if O_NOATIME:
        try:
            return os.open(path, flags | O_NOATIME)
        except PermissionError:
            pass  # O_NOATIME requires ownership
    return os.open(path, flags)


def open_checked(path, size, ino, mtime_ns):
    fd = open_ro(path)
    st = os.fstat(fd)
    if st.st_ino != ino or st.st_size != size or st.st_mtime_ns != mtime_ns:
        os.close(fd)
        raise Changed()
    return os.fdopen(fd, "rb", buffering=0)


def still_same(f, size, mtime_ns):
    st = os.fstat(f.fileno())
    if st.st_size != size or st.st_mtime_ns != mtime_ns:
        raise Changed()


def die_with_parent():
    """Linux: receive SIGTERM when the parent process exits (PR_SET_PDEATHSIG)."""
    if sys.platform.startswith("linux"):
        try:
            import ctypes
            import ctypes.util
            libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
            libc.prctl(1, signal.SIGTERM)          # PR_SET_PDEATHSIG
        except Exception:
            pass


def worker_init(log_dir=None):
    # SIGINT/SIGHUP are handled by the main process.
    global _WLOG
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    if hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
    die_with_parent()  # parent is the forkserver
    if log_dir:
        try:
            _WLOG = ProcLog(os.path.join(log_dir, "worker_%d.log" % os.getpid()), "worker %d" % os.getpid())
            _WLOG.write("INFO", "worker process started (Python %s)" % sys.version.split()[0])
        except OSError:
            _WLOG = None


@contextlib.contextmanager
def signals_held():
    """Defer SIGINT/SIGTERM/SIGHUP for the duration of the block."""
    sigs = {signal.SIGINT, signal.SIGTERM}
    if hasattr(signal, "SIGHUP"):
        sigs.add(signal.SIGHUP)
    try:
        old = signal.pthread_sigmask(signal.SIG_BLOCK, sigs)
    except (AttributeError, OSError, ValueError):
        old = None
    try:
        yield
    finally:
        if old is not None:
            signal.pthread_sigmask(signal.SIG_SETMASK, old)


# ---- run log
def utc_stamp(t=None):
    t = time.time() if t is None else t
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + (".%06dZ" % int((t % 1) * 1000000))


class ProcLog:
    """Single-writer O_APPEND log; one os.write() per record, so records never interleave."""

    def __init__(self, path, who):
        self.path, self.who = path, who
        self.error = None
        self.fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | O_CLOEXEC, 0o644)

    def write(self, level, msg):
        if self.fd is None or self.error:
            return
        ts = utc_stamp()
        data = "".join("%s | %-5s | %-14s | %s\n" % (ts, level, self.who, disp(line).replace("\r", ""))
                       for line in str(msg).split("\n"))
        buf = data.encode("utf-8", "backslashreplace")
        try:
            while buf:
                buf = buf[os.write(self.fd, buf):]
        except OSError as e:
            self.error = err_text(e)  # reported at end of run

    def close(self):
        if self.fd is not None:
            try:
                os.close(self.fd)
            except OSError:
                pass
            self.fd = None


_WLOG = None  # per-worker log


def wlog(level, msg):
    if _WLOG is not None:
        _WLOG.write(level, msg)


def merge_logs(log_dir, dest):
    """Merge time-ordered per-writer logs into one file (atomic)."""
    names = sorted(n for n in os.listdir(log_dir) if n.endswith(".log"))
    files = [open(os.path.join(log_dir, n), encoding="utf-8", errors="backslashreplace") for n in names]
    try:
        with atomic_text(dest) as out:
            for line in heapq.merge(*files, key=lambda l: l[:27]):
                out.write(line)
    finally:
        for fh in files:
            fh.close()
    return len(names)


# ---- atomic writes
@contextlib.contextmanager
def atomic_text(path, gz=False):
    """Write to a temp file, fsync, rename over the target. Readers never see a partial file."""
    tmp = "%s.partial-%d" % (path, os.getpid())
    raw = open(tmp, "wb")
    fh = inner = None
    try:
        if gz:
            inner = gzip.GzipFile(fileobj=raw, mode="wb", compresslevel=1)
            fh = io.TextIOWrapper(inner, encoding="utf-8", errors="backslashreplace")
        else:
            fh = io.TextIOWrapper(raw, encoding="utf-8", errors="backslashreplace")
        yield fh
        fh.flush()
        if gz:
            fh.detach()
            inner.close()
        else:
            fh.detach()
        raw.flush()
        os.fsync(raw.fileno())
        raw.close()
        os.replace(tmp, path)
    except BaseException:
        if fh is not None:
            try:
                fh.detach()
            except Exception:
                pass
        if inner is not None:  # else GzipFile finalizer writes to a closed file
            try:
                inner.close()
            except Exception:
                pass
        try:
            raw.close()
        except Exception:
            pass
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


# ---- system / storage capture
def _read(path, default=""):
    try:
        with open(path) as fh:
            return fh.read()
    except (OSError, UnicodeDecodeError):
        return default


def _meminfo():
    out = {}
    for line in _read("/proc/meminfo").splitlines():
        k, _, v = line.partition(":")
        parts = v.split()
        if parts and parts[0].isdigit():
            out[k.strip()] = int(parts[0]) * 1024
    return out


def _proc_rss(pid="self"):
    for line in _read("/proc/%s/status" % pid).splitlines():
        if line.startswith("VmRSS:"):
            try:
                return int(line.split()[1]) * 1024
            except (IndexError, ValueError):
                return None
    return None


def _pkg_version(name):
    try:
        from importlib.metadata import version
        return version(name)
    except Exception:
        return None


def _cpu_info():
    model, mhz, sockets, cores = None, None, set(), set()
    phys = None
    for line in _read("/proc/cpuinfo").splitlines():
        k, _, v = line.partition(":")
        k, v = k.strip(), v.strip()
        if k == "model name" and model is None:
            model = v
        elif k == "cpu MHz" and mhz is None:
            mhz = v
        elif k == "physical id":
            phys = v
            sockets.add(v)
        elif k == "core id":
            cores.add((phys, v))
    return {"model": model or platform.processor() or platform.machine(),
            "architecture": platform.machine(),
            "sockets": len(sockets) or None,
            "physical_cores": len(cores) or None,
            "logical_cpus": os.cpu_count(),
            "usable_cpus_for_this_process": WORKERS,
            "cpu_mhz": mhz,
            "cgroup_cpu_quota": (_read("/sys/fs/cgroup/cpu.max").strip()
                                 or _read("/sys/fs/cgroup/cpu/cpu.cfs_quota_us").strip() or None)}


def collect_system_info(argv):
    """Host, CPU, memory, limits, Python and environment details."""
    info = collections.OrderedDict()
    now = time.time()
    os_release = {}
    for line in _read("/etc/os-release").splitlines():
        k, _, v = line.partition("=")
        os_release[k] = v.strip().strip('"')
    try:
        user = pwd.getpwuid(os.getuid()).pw_name
    except KeyError:
        user = str(os.getuid())
    try:
        load = os.getloadavg()
    except (AttributeError, OSError):
        load = None
    uptime = _read("/proc/uptime").split()
    info["run"] = collections.OrderedDict([
        ("started_local", fmt_time(now, "%Y-%m-%d %H:%M:%S %Z")), ("started_utc", utc_stamp(now)),
        ("command", " ".join(argv)), ("cwd", os.getcwd()), ("pid", os.getpid()), ("ppid", os.getppid()),
        ("user", user), ("uid", os.getuid()), ("euid", os.geteuid()), ("script_version", VERSION)])
    info["host"] = collections.OrderedDict([
        ("hostname", platform.node()), ("os", os_release.get("PRETTY_NAME") or platform.platform()),
        ("kernel", " ".join(os.uname()[2:4])), ("platform", platform.platform()),
        ("uptime_hours", round(float(uptime[0]) / 3600, 1) if uptime else None),
        ("load_average_1_5_15", load),
        ("container_hint", "docker" if os.path.exists("/.dockerenv") else
         ("podman/container" if os.path.exists("/run/.containerenv") else None))])
    info["python"] = collections.OrderedDict([
        ("version", sys.version.split()[0]), ("implementation", platform.python_implementation()),
        ("executable", sys.executable), ("prefix", sys.prefix),
        ("rich", _pkg_version("rich")), ("tqdm", _pkg_version("tqdm")), ("argcomplete", _pkg_version("argcomplete"))])
    info["cpu"] = _cpu_info()
    mem = _meminfo()
    cg_mem = (_read("/sys/fs/cgroup/memory.max").strip()
              or _read("/sys/fs/cgroup/memory/memory.limit_in_bytes").strip() or None)
    info["memory"] = collections.OrderedDict([
        ("total", mem.get("MemTotal")), ("available", mem.get("MemAvailable")),
        ("swap_total", mem.get("SwapTotal")), ("swap_free", mem.get("SwapFree")), ("cgroup_limit", cg_mem)])
    limits = collections.OrderedDict()
    try:
        import resource
        for name in ("RLIMIT_NOFILE", "RLIMIT_NPROC", "RLIMIT_AS", "RLIMIT_FSIZE"):
            if hasattr(resource, name):
                soft, hard = resource.getrlimit(getattr(resource, name))
                limits[name] = [None if v == resource.RLIM_INFINITY else v for v in (soft, hard)]
    except ImportError:
        pass
    info["limits"] = limits
    info["environment"] = collections.OrderedDict(
        (k, os.environ[k]) for k in ("SHELL", "TERM", "LANG", "LC_ALL", "TZ", "SLURM_JOB_ID", "SLURM_CPUS_PER_TASK",
                                     "PBS_JOBID", "LSB_JOBID", "OMP_NUM_THREADS", "CONDA_DEFAULT_ENV", "VIRTUAL_ENV")
        if k in os.environ)
    return info


NETWORK_FS = {"nfs", "nfs4", "cifs", "smb3", "smbfs", "lustre", "gpfs", "beegfs", "ceph", "glusterfs",
              "fuse.sshfs", "fuse.glusterfs", "fuse.ceph", "9p", "afs"}


def _mounts():
    """Parse /proc/self/mountinfo."""
    rows = []
    for line in _read("/proc/self/mountinfo").splitlines():
        left, sep, right = line.partition(" - ")
        f, r = left.split(), right.split()
        if len(f) < 6 or len(r) < 2:
            continue
        unesc = lambda s: re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), s)
        rows.append({"mount_point": unesc(f[4]), "majmin": f[2], "options": f[5], "fstype": r[0],
                     "source": unesc(r[1]), "super_options": r[2] if len(r) > 2 else ""})
    return rows


def _block_device(majmin):
    """Block device details for MAJ:MIN from /sys (best effort)."""
    try:
        dev = os.path.realpath("/sys/dev/block/%s" % majmin)
    except OSError:
        return None
    if not os.path.exists(dev):
        return None
    name = os.path.basename(dev)
    disk = dev if os.path.exists(os.path.join(dev, "queue")) else os.path.dirname(dev)
    rot = _read(os.path.join(disk, "queue", "rotational")).strip()
    sectors = _read(os.path.join(dev, "size")).strip()
    return collections.OrderedDict([
        ("device", name), ("disk", os.path.basename(disk)),
        ("model", _read(os.path.join(disk, "device", "model")).strip() or None),
        ("type", {"0": "SSD/NVMe (non-rotational)", "1": "HDD (rotational)"}.get(rot, "unknown")),
        ("size", human(int(sectors) * 512) if sectors.isdigit() else None),
        ("scheduler", _read(os.path.join(disk, "queue", "scheduler")).strip() or None)])


def storage_info_for(path):
    """Filesystem, mount, space, inode and device details for path."""
    path = os.path.realpath(path)
    mounts = _mounts()
    best = None
    for m in mounts:
        mp = m["mount_point"]
        if path == mp or path.startswith(mp.rstrip("/") + "/"):
            if best is None or len(mp) >= len(best["mount_point"]):
                best = m
    out = collections.OrderedDict([("path", path)])
    try:
        sv = os.statvfs(path)
        out["size"] = human(sv.f_blocks * sv.f_frsize)
        out["used"] = human((sv.f_blocks - sv.f_bfree) * sv.f_frsize)
        out["free_for_user"] = human(sv.f_bavail * sv.f_frsize)
        out["inodes_total"] = sv.f_files
        out["inodes_free"] = sv.f_ffree
        out["block_size"] = sv.f_frsize
        out["max_name_length"] = sv.f_namemax
    except OSError as e:
        out["statvfs_error"] = err_text(e)
    if best:
        out["mount_point"] = best["mount_point"]
        out["filesystem"] = best["fstype"]
        out["source"] = best["source"]
        out["mount_options"] = best["options"]
        out["network_filesystem"] = best["fstype"] in NETWORK_FS or best["fstype"].startswith("nfs")
        out["block_device"] = _block_device(best["majmin"])
        prefix = path.rstrip("/") + "/"
        out["other_filesystems_mounted_inside"] = [m["mount_point"] for m in mounts
                                                   if m["mount_point"].startswith(prefix)][:50]
    return out


# ---- monitor
HEARTBEAT = 10  # s
STALL_WARN = 120  # s without progress before warning
STALL_REPEAT = 300
TRACK_LOCK = threading.Lock()
TRACK = {}  # future -> (submit time, label)


def track(fut, label):
    with TRACK_LOCK:
        TRACK[fut] = (time.time(), label)


def untrack(fut):
    with TRACK_LOCK:
        TRACK.pop(fut, None)


class Monitor:
    """Heartbeat thread: progress, stall time, oldest task, memory, load -> monitor.log, status.txt, screen."""

    def __init__(self, log_dir, ui):
        self.log = ProcLog(os.path.join(log_dir, "monitor.log"), "monitor")
        self.status_path = os.path.join(log_dir, "status.txt")
        self.ui = ui
        self.lock = threading.Lock()
        self.phase, self.done, self.total, self.unit = "starting", 0, None, ""
        self.t0 = self.last_change = time.time()
        self.prev = (self.t0, 0)
        self.last_warn = 0.0
        self.stop_ev = threading.Event()
        self.thread = threading.Thread(target=self._run, name="spacehound-monitor")
        self.thread.daemon = True

    def note(self, phase=None, done=None, total=None):
        with self.lock:
            now = time.time()
            if phase is not None and phase != self.phase:
                self.phase, self.done, self.prev = phase, 0, (now, 0)
                self.last_change = now
            if total is not None:
                self.total = total
            if done is not None and done != self.done:
                self.done = done
                self.last_change = now

    def start(self):
        self.thread.start()

    def stop(self):
        self.stop_ev.set()
        self.thread.join(timeout=HEARTBEAT + 5)
        try:
            self.beat(final=True)
        except Exception as e:
            self.log.write("ERROR", "final heartbeat failed: %s" % e)
        self.log.close()

    def _run(self):
        while not self.stop_ev.wait(HEARTBEAT):
            try:
                self.beat()
            except Exception as e:  # never fatal
                self.log.write("ERROR", "heartbeat failed: %s: %s" % (type(e).__name__, e))

    def beat(self, final=False):
        now = time.time()
        with self.lock:
            phase, done, total, last = self.phase, self.done, self.total, self.last_change
            pt, pd = self.prev
            self.prev = (now, done)
        rate = (done - pd) / max(now - pt, 1e-6)
        with TRACK_LOCK:
            tasks = list(TRACK.values())
        oldest = min(tasks, key=lambda x: x[0]) if tasks else None
        idle = now - last
        mem = _meminfo()
        rss = _proc_rss()
        try:
            load = "%.1f %.1f %.1f" % os.getloadavg()
        except (AttributeError, OSError):
            load = "-"
        prog = format(done, ",") + ((" / " + format(total, ",") + " (%.1f%%)" % (100.0 * done / total))
                                    if total else "")
        parts = [("elapsed", hms(now - self.t0)), ("phase", phase), ("progress", prog),
                 ("rate", "%s/s" % format(int(rate), ",")), ("last progress", "%s ago" % hms(idle)),
                 ("tasks in pool", str(len(tasks))),
                 ("oldest task", ("%s, on %s" % (hms(now - oldest[0]), disp(oldest[1])[:120])) if oldest else "-"),
                 ("main process memory", human(rss) if rss else "-"),
                 ("system memory free", human(mem["MemAvailable"]) if "MemAvailable" in mem else "-"),
                 ("load average", load)]
        stalled = (not final) and idle >= STALL_WARN and phase != "starting"
        self.log.write("FINAL" if final else ("STALL" if stalled else "BEAT"),
                       " | ".join("%s: %s" % kv for kv in parts))
        try:
            with atomic_text(self.status_path) as fh:
                fh.write("spacehound.py live status - updated every %d s (%s)\n\n" % (HEARTBEAT, utc_stamp(now)))
                for k, v in parts:
                    fh.write("%-20s %s\n" % (k + ":", v))
                if stalled:
                    fh.write("\nNO PROGRESS FOR %s - possibly waiting on slow or hung storage%s\n" % (
                        hms(idle), (" (%s)" % disp(oldest[1])) if oldest else ""))
                if final:
                    fh.write("\nRun finished.\n")
        except OSError as e:
            self.log.write("ERROR", "could not update status.txt: %s" % err_text(e))
        if not final:
            self.ui.live("%s | last progress %s ago | %s" % (hms(now - self.t0), hms(idle), load), stalled)
            if stalled and now - self.last_warn >= STALL_REPEAT:
                self.last_warn = now
                self.ui.warn("no progress for %s in '%s'. Still running; it may be waiting on slow or hung "
                             "storage%s. Live status: %s" % (hms(idle), phase,
                                                             (" (oldest task: %s)" % disp(oldest[1])) if oldest else "",
                                                             self.status_path))


def hms(sec):
    sec = int(max(0, sec))
    return "%d:%02d:%02d" % (sec // 3600, sec % 3600 // 60, sec % 60)


# ---- display: rich > tqdm > plain
def format_table(title, columns, rows):
    heads = [c[0] for c in columns]
    widths = [len(h) for h in heads]
    for r in rows:
        for i, cell in enumerate(r):
            widths[i] = max(widths[i], len(cell))
    widths = [min(w, 60) for w in widths]

    def fmt(cells):
        out = []
        for (name, just), w, cell in zip(columns, widths, cells):
            cell = cell if len(cell) <= w else cell[:w - 1] + "~"
            out.append(cell.rjust(w) if just == "right" else cell.ljust(w))
        return "  ".join(out).rstrip()
    return [title, fmt(heads), "  ".join("-" * w for w in widths)] + [fmt(r) for r in rows]


def _write_out(text):
    try:
        sys.stdout.write(text)
        sys.stdout.flush()
    except UnicodeEncodeError:
        sys.stdout.write(text.encode("ascii", "backslashreplace").decode("ascii"))
        sys.stdout.flush()


class PlainBackend:
    """No dependencies. TTY: one status line redrawn with CR. Non-TTY: status line every STATUS_EVERY s."""
    name = "plain"

    def __init__(self, live_line):
        self.cr = live_line
        self.tasks = collections.OrderedDict()
        self.live_text = ""
        self.shown = 0
        self.last_draw = 0.0
        self.last_line = 0.0

    def _clear(self):
        if self.cr and self.shown:
            _write_out("\r" + " " * self.shown + "\r")
            self.shown = 0

    def _status(self):
        parts = []
        if self.tasks:
            rec = list(self.tasks.values())[-1]
            p = rec["desc"]
            if rec["total"]:
                p += "  %.1f%%" % (100.0 * rec["done"] / rec["total"])
            parts.append(p)
        if self.live_text:
            parts.append(self.live_text)
        return "  |  ".join(parts)

    def _draw(self, force=False):
        now = time.time()
        if self.cr:
            if not force and now - self.last_draw < 0.25:
                return
            self.last_draw = now
            width = max(20, shutil.get_terminal_size((100, 20)).columns - 1)
            line = self._status()[:width]
            pad = max(0, self.shown - len(line))
            _write_out("\r" + line + " " * pad)
            self.shown = len(line) + pad
        elif force or now - self.last_line >= STATUS_EVERY:
            text = self._status()
            if text:
                self.last_line = now
                _write_out("    [%s] %s\n" % (time.strftime("%H:%M:%S"), text))

    def message(self, text, style=None):
        self._clear()
        _write_out(text + "\n")
        if self.cr:
            self._draw(force=True)

    def rule(self, title):
        self.message("")
        self.message("== %s %s" % (title, "=" * max(3, 72 - len(title))))

    def panel(self, title, lines):
        self.message("+-- %s" % title)
        for line in lines:
            self.message("|  " + line)
        self.message("+--")

    def table(self, title, columns, rows):
        for line in format_table(title, columns, rows):
            self.message(line)

    def confirm(self, question):
        self._clear()
        sys.stderr.write(question + " [y/N]: ")
        sys.stderr.flush()
        line = sys.stdin.readline()
        if not line:  # EOF = no
            sys.stderr.write("\n")
            return False
        return line.strip().lower() in ("y", "yes")

    def task_add(self, tid, rec):
        self.tasks[tid] = rec
        if not self.cr:
            self.message("... " + rec["desc"])
        self._draw(force=self.cr)

    def task_update(self, tid, rec):
        self.tasks[tid] = rec
        self._draw()

    def task_done(self, tid, rec):
        self.tasks.pop(tid, None)
        self.message("    done: %s (%s)" % (rec["desc"], hms(time.time() - rec["t"])))

    def live(self, text, stalled):
        self.live_text = ("NO PROGRESS? " if stalled else "") + text
        self._draw(force=self.cr)

    def start(self):
        pass

    def stop(self):
        self._clear()

    def save(self, out_dir):
        pass  # screen output is already in run.log


class TqdmBackend(PlainBackend):
    name = "tqdm"

    def __init__(self):
        PlainBackend.__init__(self, live_line=False)
        from tqdm import tqdm
        self.tqdm = tqdm
        self.bars = collections.OrderedDict()

    def message(self, text, style=None):
        self.tqdm.write(text, file=sys.stdout)

    def task_add(self, tid, rec):
        cols = shutil.get_terminal_size((0, 0)).columns
        # 0x0 terminal: tqdm draws nothing; use a fixed size. nrows needs tqdm >= 4.48.
        size = {"dynamic_ncols": True} if cols > 0 else {"ncols": 100, "nrows": 40}
        try:
            bar = self.tqdm(total=rec["total"], desc=rec["desc"], leave=True, mininterval=0.5,
                            file=sys.stderr, **size)
        except (TypeError, KeyError):
            size.pop("nrows", None)
            bar = self.tqdm(total=rec["total"], desc=rec["desc"], leave=True, mininterval=0.5,
                            file=sys.stderr, **size)
        self.bars[tid] = bar

    def task_update(self, tid, rec):
        bar = self.bars.get(tid)
        if bar is None:
            return
        bar.set_description_str(rec["desc"], refresh=False)
        if rec["total"] is not None and bar.total != rec["total"]:
            bar.total = rec["total"]
        delta = rec["done"] - bar.n
        bar.update(delta if delta > 0 else 0)

    def task_done(self, tid, rec):
        bar = self.bars.pop(tid, None)
        if bar is not None:
            if bar.total:
                bar.update(max(0, bar.total - bar.n))
            bar.close()

    def live(self, text, stalled):
        if self.bars:
            bar = list(self.bars.values())[-1]
            bar.set_postfix_str(("NO PROGRESS? " if stalled else "") + text, refresh=True)

    def confirm(self, question):
        for bar in self.bars.values():
            bar.clear()
        return PlainBackend.confirm(self, question)

    def stop(self):
        for bar in self.bars.values():
            bar.close()
        self.bars.clear()


class RichBackend(PlainBackend):
    """rich >= 10.0. Text is never parsed as markup."""
    name = "rich"

    def __init__(self):
        PlainBackend.__init__(self, live_line=False)
        from rich.console import Console
        from rich.panel import Panel
        from rich.table import Table
        from rich.text import Text
        from rich.progress import (Progress, SpinnerColumn, TextColumn, BarColumn,
                                   TimeElapsedColumn, TimeRemainingColumn)
        try:
            from rich.progress import TaskProgressColumn       # rich >= 12.3
            pcol = TaskProgressColumn()
            self.modern = True
        except ImportError:
            pcol = TextColumn("{task.percentage:>3.0f}%")
            self.modern = False
        self.Text, self.Panel, self.Table = Text, Panel, Table
        self.console = Console(record=True, highlight=False)
        self.progress = Progress(SpinnerColumn(), TextColumn("{task.description}"), BarColumn(), pcol,
                                 TimeElapsedColumn(), TimeRemainingColumn(), console=self.console)
        self.ids = {}
        self.live_id = None

    def message(self, text, style=None):
        self.console.print(self.Text(text, style=style or ""))

    def rule(self, title):
        self.console.rule(self.Text(title, style="bold"))

    def panel(self, title, lines):
        self.console.print(self.Panel.fit(self.Text("\n".join(lines)), title=self.Text(title)))

    def table(self, title, columns, rows):
        t = self.Table(title=self.Text(title))
        for name, just in columns:
            t.add_column(self.Text(name), justify=just)
        for r in rows:
            t.add_row(*[self.Text(c) for c in r])
        self.console.print(t)

    def confirm(self, question):
        from rich.prompt import Confirm
        self.progress.stop()
        try:
            return bool(Confirm.ask(self.Text(question), default=False, console=self.console))
        except EOFError:
            self.console.print("")
            return False
        finally:
            self.progress.start()

    def start(self):
        self.progress.start()

    def stop(self):
        self.progress.stop()

    def task_add(self, tid, rec):
        total = rec["total"]
        if total is None and not self.modern:
            total = 1  # rich < 12: no indeterminate bars
        self.ids[tid] = self.progress.add_task(rec["desc"], total=total)

    def task_update(self, tid, rec):
        rid = self.ids.get(tid)
        if rid is not None:
            kw = {"description": rec["desc"], "completed": rec["done"]}
            if rec["total"] is not None:
                kw["total"] = rec["total"]
            elif not self.modern:
                kw["completed"] = 0
            self.progress.update(rid, **kw)

    def task_done(self, tid, rec):
        rid = self.ids.pop(tid, None)
        if rid is not None:
            total = rec["total"] or 1
            self.progress.update(rid, total=total, completed=total)

    def live(self, text, stalled):
        label = ("NO PROGRESS? " if stalled else "monitor: ") + text
        if self.live_id is None:
            self.live_id = self.progress.add_task(label, total=None if self.modern else 1)
        else:
            self.progress.update(self.live_id, description=label)

    def save(self, out_dir):
        self.console.save_html(os.path.join(out_dir, "run_console.html"))


def make_backend():
    """rich (TTY, UTF-8) > tqdm (TTY) > plain."""
    tty = sys.stdout.isatty()
    enc = (getattr(sys.stdout, "encoding", "") or "").lower().replace("-", "")
    if tty and enc.startswith("utf"):
        try:
            return RichBackend()
        except Exception:
            pass
    if tty:
        try:
            return TqdmBackend()
        except Exception:
            pass
    return PlainBackend(live_line=tty)


class UI:
    """Display front end: logs every message, feeds progress to the monitor."""

    def __init__(self, backend, log):
        self.b, self.log = backend, log
        self.lock = threading.RLock()
        self.monitor = None
        self.tasks = {}
        self.ids = 0

    def print(self, text, style=None, level="INFO"):
        with self.lock:
            self.log.write(level, text)
            self.b.message(text, style)

    def warn(self, text):
        self.print("WARNING: " + text, "bold yellow", "WARN")

    def error(self, text):
        self.print("ERROR: " + text, "bold red", "ERROR")

    def rule(self, title):
        with self.lock:
            self.log.write("INFO", "==== %s ====" % title)
            self.b.rule(title)

    def panel(self, title, lines):
        with self.lock:
            self.log.write("INFO", "\n".join([title] + ["  " + l for l in lines]))
            self.b.panel(title, lines)

    def table(self, title, columns, rows):
        with self.lock:
            self.log.write("INFO", "\n".join(format_table(title, columns, rows)))
            self.b.table(title, columns, rows)

    def confirm(self, question):
        with self.lock:
            self.log.write("ASK", question)
            try:
                ans = bool(self.b.confirm(question))
            except EOFError:
                ans = False
            self.log.write("ASK", "answer: %s" % ("yes" if ans else "no"))
            return ans

    def task(self, desc, total=None):
        with self.lock:
            self.ids += 1
            rec = {"desc": desc, "total": total, "done": 0, "t": time.time()}
            self.tasks[self.ids] = rec
            self.log.write("INFO", "start: %s%s" % (desc, (" (%s items)" % format(total, ",")) if total else ""))
            self.b.task_add(self.ids, dict(rec))
            if self.monitor:
                self.monitor.note(phase=desc, done=0, total=total)
            return self.ids

    def update(self, tid, description=None, completed=None, total=None):
        with self.lock:
            rec = self.tasks.get(tid)
            if rec is None:
                return
            if description is not None:
                rec["desc"] = description
            if completed is not None:
                rec["done"] = completed
            if total is not None:
                rec["total"] = total
            self.b.task_update(tid, dict(rec))
            if self.monitor:
                self.monitor.note(done=rec["done"], total=total)

    def advance(self, tid, n=1):
        with self.lock:
            rec = self.tasks.get(tid)
            if rec is None:
                return
            rec["done"] += n
            self.b.task_update(tid, dict(rec))
            if self.monitor:
                self.monitor.note(done=rec["done"])

    def finish(self, tid):
        with self.lock:
            rec = self.tasks.pop(tid, None)
            if rec is None:
                return
            self.log.write("INFO", "done: %s (%s)" % (rec["desc"], hms(time.time() - rec["t"])))
            self.b.task_done(tid, rec)

    def live(self, text, stalled):
        with self.lock:
            self.b.live(text, stalled)

    def start(self):
        self.b.start()

    def stop(self):
        with self.lock:
            self.b.stop()

    def save(self, out_dir):
        try:
            self.b.save(out_dir)
        except Exception as e:
            self.log.write("WARN", "could not save the screen copy: %s" % e)


# ---- scan worker
def new_agg():
    """Aggregate for one top-level item."""
    return {"bytes": 0, "files": 0, "dirs": 0, "links": 0, "old_bytes": 0, "old_files": 0,
            "min_mtime": None, "max_mtime": None,
            "types": collections.Counter(), "type_files": collections.Counter(),
            "sub": collections.Counter(), "owners": collections.Counter(),
            "big": [], "errors": 0, "mounts": [], "hardlink_dup_bytes": 0}


def account_file(a, sub, nbytes, label, uid, mtime, rel, cutoff):
    a["bytes"] += nbytes
    a["files"] += 1
    a["types"][label] += nbytes
    a["type_files"][label] += 1
    a["sub"][sub] += nbytes
    a["owners"][uid] += nbytes
    if mtime < cutoff:
        a["old_bytes"] += nbytes
        a["old_files"] += 1
    if a["min_mtime"] is None or mtime < a["min_mtime"]:
        a["min_mtime"] = mtime
    if a["max_mtime"] is None or mtime > a["max_mtime"]:
        a["max_mtime"] = mtime
    if len(a["big"]) < TOPN:
        heapq.heappush(a["big"], (nbytes, rel))
    elif nbytes > a["big"][0][0]:
        heapq.heapreplace(a["big"], (nbytes, rel))


def merge_agg(dst, src):
    for k in ("bytes", "files", "dirs", "links", "old_bytes", "old_files", "errors", "hardlink_dup_bytes"):
        dst[k] += src[k]
    for k in ("types", "type_files", "sub", "owners"):
        dst[k].update(src[k])
    for k, fn in (("min_mtime", min), ("max_mtime", max)):
        vals = [v for v in (dst[k], src[k]) if v is not None]
        dst[k] = fn(vals) if vals else None
    dst["big"] = heapq.nlargest(TOPN, dst["big"] + src["big"])
    heapq.heapify(dst["big"])
    dst["mounts"].extend(src["mounts"])


def scan(task):
    """Walk up to WALK_BUDGET entries; return aggregates, candidates, issues and unvisited dirs."""
    (root, rels, root_dev, root_ino, cutoff, temp_cutoff, do_map, do_dup, do_clean,
     inv_dir, skip) = task
    t_start = time.time()
    aggs, hardlinks, dups, integ, issues = {}, [], [], [], []
    dirsz, cand, temps, inv = {}, {}, [], []
    stack = list(rels)
    n = 0

    def A(top):
        a = aggs.get(top)
        if a is None:
            a = aggs[top] = new_agg()
        return a

    def D(rel):
        d = dirsz.get(rel)
        if d is None:
            d = dirsz[rel] = [0, 0]
        return d

    while stack and n < WALK_BUDGET:
        rel = stack.pop()
        top = rel.split("/", 1)[0]
        path = os.path.join(root, rel)
        try:
            dmtime = os.lstat(path).st_mtime if do_clean else 0.0
            it = os.scandir(path)
        except OSError as e:
            A(top)["errors"] += 1
            issues.append((top, classify_oserror(e), rel, err_text(e)))
            continue
        here = D(rel) if do_map else None
        protected = do_clean and any(p in PROTECT_NAMES or p.startswith(".") for p in rel.split("/"))
        content = False  # non-removable content present
        nsub = 0
        try:
            with it:
                for entry in it:
                    n += 1
                    name = entry.name
                    erel = rel + "/" + name
                    t, sub = split_rel(erel)
                    a = A(t)
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError as e:
                        content = True
                        a["errors"] += 1
                        issues.append((t, classify_oserror(e), erel, err_text(e)))
                        continue
                    mode = st.st_mode
                    if stat.S_ISLNK(mode):
                        content = True
                        a["links"] += 1
                        if do_map:
                            try:
                                target = os.readlink(entry.path)
                            except OSError:
                                target = "?"
                            inv.append((erel, "symlink", 0, 0, st.st_mtime, st.st_uid, 1, target))
                            if not os.path.exists(entry.path):
                                issues.append((t, "broken_symlink", erel, "-> " + target))
                    elif stat.S_ISDIR(mode):
                        content_dir = "\n" in name or name in PROTECT_NAMES or name.startswith(".")
                        if erel in skip:
                            content = True  # own report/log folder
                            continue
                        if st.st_dev != root_dev:
                            content = True
                            a["mounts"].append(erel)
                            continue
                        if st.st_ino == root_ino:
                            content = True
                            issues.append((t, "fs_loop", erel, "this folder is the location itself"))
                            continue
                        db = disk_bytes(st)
                        a["dirs"] += 1
                        a["bytes"] += db
                        a["sub"][sub] += db
                        if do_map:
                            D(erel)[0] += db
                        stack.append(erel)
                        if content_dir:
                            content = True
                        else:
                            nsub += 1
                    elif stat.S_ISREG(mode):
                        nbytes = disk_bytes(st)
                        label = ftype(name)
                        if st.st_nlink > 1:
                            hardlinks.append((st.st_dev, st.st_ino, nbytes, t, sub, label,
                                              st.st_uid, st.st_mtime, erel, rel))
                        else:
                            account_file(a, sub, nbytes, label, st.st_uid, st.st_mtime, erel, cutoff)
                            if here is not None:
                                here[0] += nbytes
                                here[1] += 1
                        is_temp = name.lower().endswith(TEMP_SUFFIXES)
                        if (do_clean and is_temp and not protected and st.st_nlink == 1
                                and st.st_mtime < temp_cutoff and "\n" not in name and not name.startswith(".")):
                            temps.append((erel, st.st_size, st.st_mtime_ns, st.st_ino, nbytes, st.st_uid,
                                          label, st.st_mtime))
                        else:
                            content = True
                        if do_map:
                            inv.append((erel, "file", st.st_size, nbytes, st.st_mtime, st.st_uid,
                                        st.st_nlink, ""))
                            if st.st_size == 0 and label in DATA_LABELS:
                                issues.append((t, "empty_data_file", erel, "0 bytes"))
                            if is_temp:
                                issues.append((t, "partial_download", erel, human(st.st_size)))
                            if st.st_size > 0:
                                k = integrity_kind(name)
                                if k:
                                    integ.append((erel, st.st_size, k))
                        if do_dup and st.st_size >= DUP_MIN_SIZE:
                            dups.append((st.st_size, st.st_dev, st.st_ino, erel, st.st_mtime_ns))
                    else:
                        content = True                  # socket, fifo, device
        except OSError as e:
            content = True
            A(top)["errors"] += 1
            issues.append((top, classify_oserror(e), rel, "listing interrupted: " + err_text(e)))
        if do_clean and not content and not protected:
            cand[rel] = (nsub, dmtime)

    inv_error = None
    if inv:
        # per-process shard; rows never pass through the pool
        names = {}
        try:
            with open(os.path.join(inv_dir, "part_%d.tsv" % os.getpid()), "a",
                      encoding="utf-8", errors="backslashreplace") as fh:
                for rel, kind, size, nbytes, mtime, uid, nlink, extra in inv:
                    if uid not in names:
                        names[uid] = uname(uid)
                    fh.write("%s\t%s\t%d\t%d\t%s\t%s\t%d\t%s\n" % (
                        tsv(rel), kind, size, nbytes, fmt_time(mtime), names[uid], nlink, tsv(extra)))
        except OSError as e:
            inv_error = err_text(e)
            wlog("ERROR", "inventory shard write failed: %s" % inv_error)
    wlog("INFO", "walk task from %s: %s entries, %d problems, %d folders handed back, %.2f s" % (
        disp(rels[0]) + (" (+%d)" % (len(rels) - 1) if len(rels) > 1 else ""), format(n, ","), len(issues),
        len(stack), time.time() - t_start))
    return {"aggs": aggs, "hardlinks": hardlinks, "dups": dups, "integ": integ, "issues": issues,
            "dirsz": dirsz, "cand": cand, "temps": temps, "leftover": stack, "n": n, "inv_error": inv_error}


# ---- hash workers
def _read_exact(f, length):
    chunks, got = [], 0
    while got < length:
        b = f.read(min(READ_BLOCK, length - got))
        if not b:
            break
        chunks.append(b)
        got += len(b)
    return b"".join(chunks), got


def hash_sample_batch(batch):
    """BLAKE2b of 64 KiB at start, middle and end (whole file if small)."""
    root, items = batch
    out = []
    t_start = time.time()
    for rel, size, ino, mtime_ns in items:
        try:
            h = hashlib.blake2b(digest_size=20)
            with open_checked(os.path.join(root, rel), size, ino, mtime_ns) as f:
                if size <= 3 * SAMPLE:
                    data, got = _read_exact(f, size)
                    if got != size:
                        raise Changed()
                    h.update(data)
                else:
                    for off in (0, size // 2 - SAMPLE // 2, size - SAMPLE):
                        f.seek(off)
                        data, got = _read_exact(f, SAMPLE)
                        if got != SAMPLE:
                            raise Changed()
                        h.update(data)
                still_same(f, size, mtime_ns)
            out.append((rel, h.hexdigest(), None, None))
        except Changed:
            out.append((rel, None, "changed_during_scan", "size, time or inode differs from the scan"))
        except OSError as e:
            out.append((rel, None, classify_oserror(e), err_text(e)))
    wlog("INFO", "sampled-hash batch: %d files, %d problems, %.2f s" % (
        len(items), sum(1 for o in out if o[1] is None), time.time() - t_start))
    return out


def hash_chunk_batch(batch):
    """BLAKE2b of file pieces; each file is verified unchanged before and after."""
    root, jobs = batch
    out = []
    t_start = time.time()
    for rel, idx, offset, length, size, ino, mtime_ns in jobs:
        try:
            h = hashlib.blake2b(digest_size=20)
            with open_checked(os.path.join(root, rel), size, ino, mtime_ns) as f:
                f.seek(offset)
                left = length
                while left:
                    b = f.read(min(READ_BLOCK, left))
                    if not b:
                        raise Changed()
                    h.update(b)
                    left -= len(b)
                still_same(f, size, mtime_ns)
            out.append((rel, idx, h.digest(), None, None))
        except Changed:
            out.append((rel, idx, None, "changed_during_scan", "size, time or inode differs from the scan"))
        except OSError as e:
            out.append((rel, idx, None, classify_oserror(e), err_text(e)))
    nbytes = sum(j[3] for j in jobs)
    el = time.time() - t_start
    wlog("INFO", "full-hash batch: %d pieces, %s read, %.2f s (%s/s)" % (
        len(jobs), human(nbytes), el, human(nbytes / max(el, 1e-6))))
    return out


# ---- integrity worker
def check_file(path, size, kind):
    """Format check (magic bytes, end-of-file marker, zip index). Returns a problem or None."""
    with os.fdopen(open_ro(path), "rb") as f:
        head = f.read(18)
        if kind in ("gzip", "bam"):
            if head[:2] != b"\x1f\x8b":
                return "not a gzip file (bad magic bytes)"
            is_bgzf = len(head) >= 14 and (head[3] & 4) and head[12:14] == b"BC"
            if kind == "bam" and not is_bgzf:
                return "BAM is not BGZF-compressed"
            if is_bgzf:
                if size < 28:
                    return "truncated (smaller than BGZF EOF block)"
                f.seek(size - 28)
                if f.read(28) != BGZF_EOF:
                    return "BGZF end-of-file marker absent: probably truncated (or written by very old software)"
        elif kind == "bz2":
            if head[:3] != b"BZh":
                return "not a bzip2 file (bad magic bytes)"
        elif kind == "xz":
            if head[:6] != b"\xfd7zXZ\x00":
                return "not an xz file (bad magic bytes)"
            f.seek(max(0, size - 2))
            if f.read(2) != b"YZ":
                return "xz footer missing: probably truncated"
        elif kind == "zstd":
            if head[:4] != b"\x28\xb5\x2f\xfd":
                return "not a zstd file (bad magic bytes)"
        elif kind == "7z":
            if head[:6] != b"7z\xbc\xaf\x27\x1c":
                return "not a 7z file (bad magic bytes)"
        elif kind == "cram":
            if head[:4] != b"CRAM":
                return "not a CRAM file (bad magic bytes)"
        elif kind == "zip":
            try:
                with zipfile.ZipFile(f):
                    pass
            except zipfile.BadZipFile as e:
                return "bad zip: %s" % e
    return None


def integ_batch(batch):
    """check_file over a batch."""
    root, items = batch
    out = []
    t_start = time.time()
    for rel, size, kind in items:
        try:
            prob = check_file(os.path.join(root, rel), size, kind)
            if prob:
                out.append((rel, "bad_compressed", "%s: %s" % (kind, prob)))
        except OSError as e:
            out.append((rel, classify_oserror(e), err_text(e)))
        except Exception as e:  # record; never fatal
            out.append((rel, "bad_compressed", "%s: %s: %s" % (kind, type(e).__name__, e)))
    wlog("INFO", "integrity batch: %d files, %d problems, %.2f s" % (len(items), len(out), time.time() - t_start))
    return out


# ---- pool drivers
def run_walk(pool, fn, initial, make_task, on_result, on_task_error, tick):
    """Run walk tasks with dynamic splitting; at most INFLIGHT tasks in the pool."""
    queue = collections.deque(initial)
    inflight = {}
    while queue or inflight:
        while queue and len(inflight) < INFLIGHT:
            t = queue.popleft()
            f = pool.submit(fn, t)
            inflight[f] = t
            track(f, "folder " + t[1][0])
        done, _ = wait(list(inflight), timeout=0.5, return_when=FIRST_COMPLETED)
        for f in done:
            t = inflight.pop(f)
            untrack(f)
            try:
                r = f.result()
            except BrokenProcessPool:
                raise
            except Exception as e:
                on_task_error(t, e)
                continue
            leftover = on_result(r)
            if leftover:
                for part in split_list(leftover, WALK_SPLIT):
                    queue.append(make_task(part))
        tick(len(queue) + len(inflight))


def run_bounded(pool, fn, batches, on_result, on_task_error):
    """Run independent batches, at most INFLIGHT in the pool."""
    pending, it, exhausted = {}, iter(batches), False
    while True:
        while not exhausted and len(pending) < INFLIGHT:
            try:
                b = next(it)
            except StopIteration:
                exhausted = True
                break
            f = pool.submit(fn, b)
            pending[f] = b
            first = b[1][0] if b[1] else None
            track(f, "file " + (first[0] if isinstance(first, tuple) else str(first)))
        if not pending:
            return
        done, _ = wait(list(pending), timeout=0.5, return_when=FIRST_COMPLETED)
        for f in done:
            b = pending.pop(f)
            untrack(f)
            try:
                r = f.result()
            except BrokenProcessPool:
                raise
            except Exception as e:
                on_task_error(b, e)
                continue
            on_result(b, r)


def stop_pool(pool):
    """Terminate workers; pool shutdown bounded to 10 s so a worker blocked in the kernel cannot hang exit."""
    if pool is None:
        return
    try:
        if hasattr(pool, "terminate_workers"):          # Python 3.14+
            pool.terminate_workers()
        else:
            for proc in list((getattr(pool, "_processes", None) or {}).values()):
                proc.terminate()
    except Exception:
        pass

    def _shutdown():
        try:
            pool.shutdown(wait=True)
        except Exception:
            pass
    t = threading.Thread(target=_shutdown, name="pool-shutdown")
    t.daemon = True
    t.start()
    t.join(10)


# ---- audit
class Audit:
    """Run state and phases: scan, clean, map, dupcheck, reports."""
    def __init__(self, args, ui, log_dir=None):
        self.a = args
        self.ui = ui
        self.log_dir = log_dir
        self.out = None
        self.t0 = time.time()
        self.issues = []
        self.clean = None
        self.aggs, self.kinds, self.dirsz = {}, {}, {}
        self.dup_cand, self.integ_cand = [], []
        self.dup_groups, self.dup_stats = [], None
        self.integ_checked = 0
        self.mapped = False
        self.cand, self.temps, self.root_inv = {}, [], []
        self.incomplete_tops = set()
        self.gone_tops, self.gone_rels = set(), set()
        self.inv_errors = []
        self.entries = 0

    # -- preflight
    def preflight(self):
        """Validate -d, create the report folder, check free space."""
        a = self.a
        if not a.dir or not a.dir.strip():
            raise SystemExit("ERROR: -d needs a folder (it was empty).")
        root = os.path.realpath(os.path.expanduser(a.dir))
        if not os.path.exists(root):
            raise SystemExit("ERROR: -d %s does not exist." % a.dir)
        if not os.path.isdir(root):
            raise SystemExit("ERROR: -d %s is not a folder." % a.dir)
        if not os.access(root, os.R_OK | os.X_OK):
            raise SystemExit("ERROR: no permission to read %s." % root)
        if a.clean and root in PROTECTED_ROOTS:
            raise SystemExit("ERROR: --clean refuses to touch the system path %s." % root)
        self.root = root
        st = os.lstat(root)
        self.root_dev, self.root_ino = st.st_dev, st.st_ino

        name = "spacehound_%s_%s" % (safe_name(os.path.basename(root) or "root"),
                                        time.strftime("%Y%m%d_%H%M%S"))
        last_err = None
        bases = []
        for b in (os.getcwd, lambda: os.path.expanduser("~")):
            try:
                bases.append(b())
            except OSError:  # cwd deleted
                pass
        for base in bases:
            out = os.path.join(base, name)
            k = 2
            while os.path.lexists(out):  # same-second runs
                out = os.path.join(base, "%s_%d" % (name, k))
                k += 1
            try:
                os.makedirs(out)
                probe = os.path.join(out, ".write_test")
                with open(probe, "w") as fh:
                    fh.write("ok")
                os.remove(probe)
                self.out = out
                break
            except OSError as e:
                last_err = e
        else:
            raise SystemExit("ERROR: cannot create a report folder in the current folder or home: %s" % last_err)

        free = shutil.disk_usage(self.out).free
        if free < MIN_FREE_FOR_REPORTS:
            os.rmdir(self.out)
            raise SystemExit("ERROR: only %s free where the reports would go (%s)." % (human(free), self.out))
        if a.map and free < WARN_FREE_FOR_REPORTS:
            self.ui.print("WARNING: only %s free for reports; the file inventory needs about 100 bytes "
                          "per file and may not fit." % human(free), "bold yellow")

        self.skip = set()  # own folders inside -d
        prefix = root.rstrip("/") + "/"
        for own in (self.out, self.log_dir):
            if own and own.startswith(prefix):
                self.skip.add(own[len(prefix):])
        if a.clean and os.geteuid() == 0:
            self.ui.print("WARNING: running as root: --clean can remove items owned by ANY user.", "bold yellow")

    # -- scan
    def do_walk(self, pool):
        """Single parallel scan; collects data for every selected mode."""
        a, ui, root = self.a, self.ui, self.root
        ui.rule("Scanning %s" % root)
        now = time.time()
        cutoff = self.old_cutoff = now - OLD_DAYS * 86400
        temp_cutoff = now - TEMP_FILE_MIN_AGE_DAYS * 86400
        inv_dir = self.inv_dir = os.path.join(self.out, ".inventory_parts")
        if a.map:
            os.makedirs(inv_dir, exist_ok=True)

        def task_for(rels):
            return (root, rels, self.root_dev, self.root_ino, cutoff, temp_cutoff, a.map, a.dupcheck, a.clean,
                    inv_dir, frozenset(self.skip))

        initial = []
        with os.scandir(root) as it:
            entries = list(it)
        for entry in entries:
            name = entry.name
            if name in self.skip:
                continue  # own report/log folder
            ag = self.aggs[name] = new_agg()
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError as e:
                self.kinds[name] = "unreadable"
                ag["errors"] += 1
                self.issues.append((name, classify_oserror(e), name, err_text(e)))
                continue
            if stat.S_ISLNK(st.st_mode):
                try:
                    target = os.readlink(entry.path)
                except OSError:
                    target = "?"
                self.kinds[name] = "symlink -> %s" % target
                ag["links"] += 1
                self.root_inv.append((name, "symlink", 0, 0, st.st_mtime, st.st_uid, 1, target))
                if a.map and not os.path.exists(entry.path):
                    self.issues.append((name, "broken_symlink", name, "-> " + target))
            elif stat.S_ISDIR(st.st_mode):
                if st.st_dev != self.root_dev:
                    self.kinds[name] = "mount point (other filesystem, not scanned)"
                    continue
                if st.st_ino == self.root_ino:
                    self.kinds[name] = "filesystem loop (not followed)"
                    self.issues.append((name, "fs_loop", name, "this folder is the location itself"))
                    continue
                self.kinds[name] = "folder"
                ag["dirs"] += 1
                ag["bytes"] += disk_bytes(st)
                if a.map:
                    self.dirsz[name] = [disk_bytes(st), 0]
                initial.append(task_for([name]))
            elif stat.S_ISREG(st.st_mode):
                self.kinds[name] = "file"
                label = ftype(name)
                nbytes = disk_bytes(st)
                account_file(ag, DIRECT, nbytes, label, st.st_uid, st.st_mtime, name, cutoff)
                self.root_inv.append((name, "file", st.st_size, nbytes, st.st_mtime, st.st_uid, st.st_nlink, ""))
                is_temp = name.lower().endswith(TEMP_SUFFIXES)
                if (a.clean and is_temp and st.st_nlink == 1 and st.st_mtime < temp_cutoff
                        and not name.startswith(".") and "\n" not in name):
                    self.temps.append((name, st.st_size, st.st_mtime_ns, st.st_ino, nbytes, st.st_uid, label,
                                       st.st_mtime))
                if a.map:
                    if st.st_size == 0 and label in DATA_LABELS:
                        self.issues.append((name, "empty_data_file", name, "0 bytes"))
                    if is_temp:
                        self.issues.append((name, "partial_download", name, human(st.st_size)))
                    if st.st_size > 0 and integrity_kind(name):
                        self.integ_cand.append((name, st.st_size, integrity_kind(name)))
                if a.dupcheck and st.st_size >= DUP_MIN_SIZE:
                    self.dup_cand.append((st.st_size, st.st_dev, st.st_ino, name, st.st_mtime_ns))
            else:
                self.kinds[name] = "special file"

        seen_inodes = set()
        state = {"n": 0, "t": time.time()}
        tid = ui.task("Scanning", total=None)

        def on_result(r):
            state["n"] += r["n"]
            for top, ag in r["aggs"].items():
                merge_agg(self.aggs.setdefault(top, new_agg()), ag)
            for rel, (b, f) in r["dirsz"].items():
                d = self.dirsz.get(rel)
                if d is None:
                    self.dirsz[rel] = [b, f]
                else:
                    d[0] += b
                    d[1] += f
            for (dev, ino, nbytes, top, sub, label, uid, mtime, rel, prel) in r["hardlinks"]:
                ag = self.aggs.setdefault(top, new_agg())
                if (dev, ino) in seen_inodes:
                    ag["hardlink_dup_bytes"] += nbytes
                else:
                    seen_inodes.add((dev, ino))
                    account_file(ag, sub, nbytes, label, uid, mtime, rel, cutoff)
                    if a.map:
                        d = self.dirsz.setdefault(prel, [0, 0])
                        d[0] += nbytes
                        d[1] += 1
            self.cand.update(r["cand"])
            self.temps.extend(r["temps"])
            self.dup_cand.extend(r["dups"])
            self.integ_cand.extend(r["integ"])
            self.issues.extend(r["issues"])
            if r["inv_error"]:
                self.inv_errors.append(r["inv_error"])
            return r["leftover"]

        def on_err(task, e):
            for rel in task[1]:
                top = rel.split("/", 1)[0]
                self.issues.append((top, "scan_incomplete", rel, "scan failed: %s: %s" % (type(e).__name__, e)))
                self.incomplete_tops.add(top)

        def tick(pending):
            el = max(time.time() - state["t"], 1e-6)
            ui.update(tid, description="Scanning  %s entries  %s/s" % (
                format(state["n"], ","), format(int(state["n"] / el), ",")))

        run_walk(pool, scan, initial, task_for, on_result, on_err, tick)
        ui.finish(tid)
        self.entries = state["n"] + len(entries)
        total = sum(g["bytes"] for g in self.aggs.values())
        ui.print("Scanned %s entries, total %s, in %.0f s with %d workers (one pass for all modes)."
                 % (format(self.entries, ","), human(total), time.time() - state["t"], WORKERS))

    # -- clean
    def do_clean(self):
        """Remove empty top-level folders and stale temp files; report inner empty folders."""
        ui, root = self.ui, self.root
        ui.rule("Clean")
        dir_cutoff = time.time() - EMPTY_DIR_MIN_AGE_DAYS * 86400

        emp_ch, old_ch = collections.Counter(), collections.Counter()
        empty, old = set(), set()
        for rel in sorted(self.cand, key=lambda r: r.count("/"), reverse=True):
            nsub, mtime = self.cand[rel]
            if emp_ch[rel] == nsub:
                empty.add(rel)
                p = parent_of(rel)
                if p:
                    emp_ch[p] += 1
                if mtime < dir_cutoff and old_ch[rel] == nsub:
                    old.add(rel)
                    if p:
                        old_ch[p] += 1
        self.cand = None

        by_top = collections.defaultdict(list)
        for r in empty:
            by_top[r.split("/", 1)[0]].append(r)
        remove_tops, recent_tops = [], []
        for top in sorted(by_top):
            if top in empty and self.kinds.get(top) == "folder" and top not in self.incomplete_tops:
                (remove_tops if top in old else recent_tops).append(top)
        rset, recset = set(remove_tops), set(recent_tops)
        remove_dirs = sorted((r for t in remove_tops for r in by_top[t]), key=lambda r: (-r.count("/"), r))
        inner = sorted(r for r in empty
                       if "/" in r and r.split("/", 1)[0] not in rset and r.split("/", 1)[0] not in recset
                       and parent_of(r) not in empty)
        inner_per_top = collections.Counter(r.split("/", 1)[0] for r in inner)
        temps = sorted(self.temps, key=lambda t: t[0])
        self.temps = None

        cl = self.clean = {
            "tops": remove_tops, "recent": recent_tops, "inner": inner, "inner_per_top": inner_per_top,
            "temps_found": len(temps), "temp_bytes": sum(t[4] for t in temps),
            "tops_removed": [], "temps_removed": 0, "freed": 0, "failed": 0, "not_done": None,
            "aborted": None}
        log = os.path.join(self.out, "cleaned.tsv")

        def write_reported(fh):
            for r in recent_tops:
                fh.write("remove_top_folder\tkept_recent\t%s\t0\tempty, but changed within %d days\n"
                         % (tsv(os.path.join(root, r)), EMPTY_DIR_MIN_AGE_DAYS))
            for r in inner:
                fh.write("empty_folder_inside\treported_only\t%s\t0\tinside non-empty folder %s\n"
                         % (tsv(os.path.join(root, r)), tsv(r.split("/", 1)[0])))

        if remove_tops:
            rows = [[disp(t), format(len(by_top[t]) - 1, ",")] for t in remove_tops[:30]]
            if len(remove_tops) > 30:
                rows.append(["... %d more" % (len(remove_tops) - 30), ""])
            ui.table("Empty top-level folders to remove (no files anywhere inside)",
                     [("Folder", "left"), ("Empty subfolders inside", "right")], rows)
        if temps:
            per = collections.defaultdict(lambda: [0, 0])
            for tt in temps:
                k = tt[0].split("/", 1)[0]
                per[k][0] += 1
                per[k][1] += tt[4]
            rows = [[disp(k), format(nf, ","), human(nb)]
                    for k, (nf, nb) in sorted(per.items(), key=lambda kv: -kv[1][1])[:20]]
            ui.table("Stale temp / interrupted-transfer files to delete (unchanged >= %d days)"
                     % TEMP_FILE_MIN_AGE_DAYS, [("Top-level folder", "left"), ("Files", "right"),
                                                ("Size", "right")], rows)
        if inner:
            ui.print("Reported only, not removed: %s empty folders inside %s non-empty top-level folders "
                     "(listed in cleaned.tsv): %s" % (
                         format(len(inner), ","), format(len(inner_per_top), ","),
                         ", ".join("%s (%d)" % (disp(k), v) for k, v in inner_per_top.most_common(8))), "cyan")
        if recent_tops:
            ui.print("Kept: %d empty top-level folders changed within %d days: %s"
                     % (len(recent_tops), EMPTY_DIR_MIN_AGE_DAYS, ", ".join(disp(r) for r in recent_tops[:10])),
                     "cyan")

        if not remove_tops and not temps:
            with outfile(log) as fh:
                fh.write("action\tstatus\tpath\tsize_bytes\tdetail\n")
                write_reported(fh)
            ui.print("Nothing to remove.")
            return

        go = False
        if self.a.yes:
            go = True
        elif sys.stdin.isatty():
            go = ui.confirm("Remove %d top-level folders and %s temp files (%s)?"
                            % (len(remove_tops), format(len(temps), ","), human(cl["temp_bytes"])))
            if not go:
                cl["not_done"] = "declined at the prompt"
        else:
            cl["not_done"] = "no terminal to ask and -y not given"

        removed_temps = []
        with outfile(log) as fh:
            fh.write("action\tstatus\tpath\tsize_bytes\tdetail\n")
            fh.flush()
            if not go:
                for tt in temps:
                    fh.write("delete_temp_file\tfound\t%s\t%d\t\n" % (tsv(os.path.join(root, tt[0])), tt[1]))
                for r in remove_dirs:
                    fh.write("remove_empty_folder\tfound\t%s\t0\t\n" % tsv(os.path.join(root, r)))
                write_reported(fh)
                ui.print("Nothing removed (%s). Full list: %s" % (cl["not_done"], log), "yellow")
                return

            tid = ui.task("Removing", total=len(temps) + len(remove_dirs))
            try:
                for tt in temps:
                    rel, size, mtime_ns, ino, nbytes = tt[:5]
                    p = os.path.join(root, rel)
                    with signals_held():  # delete and log line are not separable
                        try:
                            if os.path.realpath(p) != p:
                                raise OSError(errno.ELOOP, "path now passes through a symlink")
                            st = os.lstat(p)
                            if not stat.S_ISREG(st.st_mode) or st.st_ino != ino:
                                raise OSError(errno.ESTALE, "replaced by a different file since the scan")
                            if st.st_size != size or st.st_mtime_ns != mtime_ns:
                                raise OSError(errno.EBUSY, "changed since the scan (transfer may be active)")
                            os.unlink(p)
                        except OSError as e:
                            cl["failed"] += 1
                            fh.write("delete_temp_file\tFAILED\t%s\t%d\t%s\n" % (tsv(p), size, tsv(e.strerror or e)))
                        else:
                            removed_temps.append(tt)
                            cl["temps_removed"] += 1
                            cl["freed"] += nbytes
                            fh.write("delete_temp_file\tremoved\t%s\t%d\t\n" % (tsv(p), size))
                        fh.flush()
                    ui.advance(tid)
                for r in remove_dirs:
                    p = os.path.join(root, r)
                    with signals_held():
                        try:
                            if os.path.realpath(p) != p:
                                raise OSError(errno.ELOOP, "path now passes through a symlink")
                            if not stat.S_ISDIR(os.lstat(p).st_mode):
                                raise OSError(errno.ENOTDIR, "no longer a folder")
                            os.rmdir(p)  # fails if not empty
                        except OSError as e:
                            cl["failed"] += 1
                            fh.write("remove_empty_folder\tFAILED\t%s\t0\t%s\n" % (tsv(p), tsv(e.strerror or e)))
                        else:
                            fh.write("remove_empty_folder\tremoved\t%s\t0\t\n" % tsv(p))
                            if "/" not in r:
                                cl["tops_removed"].append(r)
                        fh.flush()
                    ui.advance(tid)
                write_reported(fh)
                fh.flush()
            except OSError as e:
                # Log write failed: stop deleting.
                cl["aborted"] = "the clean log could not be written (%s); cleaning stopped" % err_text(e)
                ui.print("STOPPED CLEANING: " + cl["aborted"], "bold red")
            ui.finish(tid)
        ui.print("Removed %d empty top-level folders and %s temp files (%s freed); %s not removed. Log: %s"
                 % (len(cl["tops_removed"]), format(cl["temps_removed"], ","), human(cl["freed"]),
                    format(cl["failed"], ","), log))
        self._forget_removed(set(cl["tops_removed"]), removed_temps)

    def _forget_removed(self, gone_tops, removed_temps):
        """Drop removed items from scan results so map/dupcheck reflect the disk after clean."""
        self.gone_tops = gone_tops
        self.gone_rels = set(t[0] for t in removed_temps)
        for top in gone_tops:
            self.aggs.pop(top, None)
            self.kinds.pop(top, None)
        if gone_tops:
            pref = tuple(t + "/" for t in gone_tops)
            self.dirsz = {k: v for k, v in self.dirsz.items() if not (k in gone_tops or k.startswith(pref))}
        for rel, size, mtime_ns, ino, nbytes, uid, label, mtime in removed_temps:
            if "/" not in rel:
                self.aggs.pop(rel, None)
                self.kinds.pop(rel, None)
                continue
            top, sub = split_rel(rel)
            if top in gone_tops:
                continue
            g = self.aggs.get(top)
            if g:
                g["bytes"] -= nbytes
                g["files"] -= 1
                g["types"][label] -= nbytes
                g["type_files"][label] -= 1
                g["sub"][sub] -= nbytes
                g["owners"][uid] -= nbytes
                if mtime < self.old_cutoff:
                    g["old_bytes"] -= nbytes
                    g["old_files"] -= 1
                g["big"] = [x for x in g["big"] if x[1] != rel]
                heapq.heapify(g["big"])
                for k in ("types", "type_files", "sub", "owners"):
                    g[k] = +g[k]
            d = self.dirsz.get(parent_of(rel))
            if d:
                d[0] -= nbytes
                d[1] -= 1

        def kept(rel):
            return rel not in self.gone_rels and rel.split("/", 1)[0] not in gone_tops
        self.issues = [i for i in self.issues if kept(i[2])]
        self.dup_cand = [d for d in self.dup_cand if kept(d[3])]
        self.integ_cand = [x for x in self.integ_cand if kept(x[0])]
        self.root_inv = [x for x in self.root_inv if kept(x[0])]

    # -- map
    def finish_map(self, pool):
        """Integrity checks, inventory.tsv.gz, folders.tsv."""
        self.mapped = True
        self._integrity(pool)
        self._build_inventory()

    def _integrity(self, pool):
        items, self.integ_cand = self.integ_cand, None
        self.integ_checked = len(items)
        if not items:
            return
        tid = self.ui.task("Checking %s compressed files" % format(len(items), ","), total=len(items))
        batches = ((self.root, items[i:i + 512]) for i in range(0, len(items), 512))

        def on_res(b, r):
            for rel, cat, detail in r:
                self.issues.append((rel.split("/", 1)[0], cat, rel, detail))
            self.ui.advance(tid, len(b[1]))

        def on_err(b, e):
            for rel, size, kind in b[1]:
                self.issues.append((rel.split("/", 1)[0], "scan_incomplete", rel,
                                    "check failed: %s: %s" % (type(e).__name__, e)))
            self.ui.advance(tid, len(b[1]))

        run_bounded(pool, integ_batch, batches, on_res, on_err)
        self.ui.finish(tid)

    def _build_inventory(self):
        tid = self.ui.task("Writing inventory", total=None)
        dest = os.path.join(self.out, "inventory.tsv.gz")
        inv_dir = self.inv_dir
        with atomic_text(dest, gz=True) as out:
            out.write("path\ttype\tsize_bytes\tdisk_bytes\tmodified\towner\thard_links\tsymlink_target\n")
            for rel, kind, size, nbytes, mtime, uid, nlink, extra in self.root_inv:
                out.write("%s\t%s\t%d\t%d\t%s\t%s\t%d\t%s\n" % (
                    tsv(rel), kind, size, nbytes, fmt_time(mtime), uname(uid), nlink, tsv(extra)))
            gone = set(tsv(r) for r in self.gone_rels) | set(tsv(t) for t in self.gone_tops)
            pref = tuple(tsv(t) + "/" for t in self.gone_tops)
            for part in sorted(os.listdir(inv_dir)):
                with open(os.path.join(inv_dir, part), encoding="utf-8", errors="backslashreplace") as fh:
                    if not gone:
                        shutil.copyfileobj(fh, out, 4 << 20)
                        continue
                    for line in fh:
                        path = line.split("\t", 1)[0]
                        if path in gone or (pref and path.startswith(pref)):
                            continue
                        out.write(line)
        shutil.rmtree(inv_dir, ignore_errors=True)

        tot = {rel: [b, f] for rel, (b, f) in self.dirsz.items()}
        for rel in sorted(tot, key=lambda r: r.count("/"), reverse=True):
            p = parent_of(rel)
            if p:
                pt = tot.setdefault(p, [0, 0])
                pt[0] += tot[rel][0]
                pt[1] += tot[rel][1]
        grand = sum(g["bytes"] for g in self.aggs.values())
        with atomic_text(os.path.join(self.out, "folders.tsv")) as fh:
            fh.write("folder\tdepth\tsize_bytes\tsize\tfiles\tpct_of_location\n")
            for rel in sorted(tot):
                b, f = tot[rel]
                fh.write("%s\t%d\t%d\t%s\t%d\t%s\n" % (tsv(os.path.join(self.root, rel)), rel.count("/") + 1,
                                                       b, human(b), f, pct(b, grand)))
        self.ui.finish(tid)

    # -- dupcheck
    def do_dupcheck(self, pool):
        """Size -> sampled hash -> full hash. Hard links excluded."""
        ui, root = self.ui, self.root
        ui.rule("Duplicate check")
        by_inode = {}
        for size, dev, ino, rel, mtime_ns in self.dup_cand:
            key = (dev, ino)
            if key not in by_inode or rel < by_inode[key][1]:
                by_inode[key] = (size, rel, ino, mtime_ns)
        self.dup_cand = None
        by_size = collections.defaultdict(list)
        for size, rel, ino, mtime_ns in by_inode.values():
            by_size[size].append((rel, ino, mtime_ns))
        groups = [(s, sorted(r)) for s, r in by_size.items() if len(r) > 1]
        self.dup_stats = {"groups": 0, "copies": 0, "wasted": 0}
        if not groups:
            ui.print("No files >= %s share a size; no duplicates." % human(DUP_MIN_SIZE))
            return

        def record_err(rel, cat, detail):
            self.issues.append((rel.split("/", 1)[0], cat, rel, "while hashing: " + detail))

        items = [(rel, s, ino, mt) for s, rels in groups for rel, ino, mt in rels]
        meta = dict((rel, (s, ino, mt)) for rel, s, ino, mt in items)
        tid = ui.task("Duplicate check 1/2: sampling %s candidates" % format(len(items), ","), total=len(items))
        sample = {}

        def on_sample(b, r):
            for rel, dig, cat, detail in r:
                if dig is None:
                    record_err(rel, cat, detail)
                else:
                    sample[rel] = dig
            ui.advance(tid, len(b[1]))

        def on_sample_err(b, e):
            for it in b[1]:
                record_err(it[0], "scan_incomplete", "%s: %s" % (type(e).__name__, e))
            ui.advance(tid, len(b[1]))

        run_bounded(pool, hash_sample_batch,
                    ((root, items[i:i + 256]) for i in range(0, len(items), 256)),
                    on_sample, on_sample_err)
        ui.finish(tid)
        regroup = collections.defaultdict(list)
        for rel, s, ino, mt in items:
            if rel in sample:
                regroup[(s, sample[rel])].append(rel)
        groups2 = [(k[0], v) for k, v in regroup.items() if len(v) > 1]

        jobs = []
        for s, rels in groups2:
            nch = max(1, -(-s // CHUNK))
            for rel in rels:
                _, ino, mt = meta[rel]
                for i in range(nch):
                    jobs.append((rel, i, i * CHUNK, min(CHUNK, s - i * CHUNK), s, ino, mt))
        batches, cur, cur_b = [], [], 0
        for j in jobs:
            cur.append(j)
            cur_b += j[3]
            if cur_b >= CHUNK or len(cur) >= 512:
                batches.append((root, cur))
                cur, cur_b = [], 0
        if cur:
            batches.append((root, cur))
        tid2 = ui.task("Duplicate check 2/2: comparing full content", total=max(1, sum(j[3] for j in jobs)))
        parts, failed = collections.defaultdict(dict), set()

        def on_full(b, r):
            for rel, idx, dig, cat, detail in r:
                if dig is None:
                    if rel not in failed:
                        record_err(rel, cat, detail)
                    failed.add(rel)
                else:
                    parts[rel][idx] = dig
            ui.advance(tid2, sum(j[3] for j in b[1]))

        def on_full_err(b, e):
            for j in b[1]:
                if j[0] not in failed:
                    record_err(j[0], "scan_incomplete", "%s: %s" % (type(e).__name__, e))
                failed.add(j[0])
            ui.advance(tid2, sum(j[3] for j in b[1]))

        run_bounded(pool, hash_chunk_batch, batches, on_full, on_full_err)
        ui.finish(tid2)
        final = collections.defaultdict(list)
        for s, rels in groups2:
            nch = max(1, -(-s // CHUNK))
            for rel in rels:
                d = parts.get(rel, {})
                if rel in failed or len(d) != nch:
                    continue
                h = hashlib.blake2b(digest_size=32)
                h.update(str(s).encode())
                for i in range(nch):
                    h.update(d[i])
                final[(s, h.hexdigest())].append(rel)
        self.dup_groups = sorted(((k[0], sorted(v)) for k, v in final.items() if len(v) > 1),
                                 key=lambda g: g[0] * (len(g[1]) - 1), reverse=True)
        wasted = sum(s * (len(r) - 1) for s, r in self.dup_groups)
        self.dup_stats = {"groups": len(self.dup_groups),
                          "copies": sum(len(r) - 1 for _, r in self.dup_groups), "wasted": wasted}
        ui.print("Duplicate groups: %s, extra copies: %s, reclaimable: %s"
                 % (format(len(self.dup_groups), ","), format(self.dup_stats["copies"], ","), human(wasted)), "bold")

    # -- reports
    def incomplete_reasons(self):
        """Reasons for exit code 3."""
        reasons = []
        n = sum(1 for i in self.issues if i[1] in INCOMPLETE_CATEGORIES)
        if n:
            reasons.append("%s parts of the location could not be scanned (see integrity_issues.tsv)" % format(n, ","))
        if self.inv_errors:
            reasons.append("the file inventory is incomplete: %s" % self.inv_errors[0])
        if self.clean and self.clean.get("aborted"):
            reasons.append(self.clean["aborted"])
        if self.clean and self.clean.get("failed"):
            reasons.append("%s clean steps failed (see cleaned.tsv)" % format(self.clean["failed"], ","))
        return reasons

    def write_reports(self):
        """REPORT.md and TSV outputs (atomic writes)."""
        a, root, out = self.a, self.root, self.out
        du = shutil.disk_usage(root)
        modes = [m for m, on in (("clean", a.clean), ("map", a.map), ("dupcheck", a.dupcheck)) if on]
        L = ["# spacehound report: `%s`" % md(root), ""]
        L += ["| | |", "|---|---|",
              "| Host / user | %s / %s |" % (md(os.uname().nodename), md(uname(os.geteuid()))),
              "| Run | %s, %.0f s, %d workers, modes: %s, spacehound.py v%s, Python %s |" % (
                  fmt_time(self.t0), time.time() - self.t0, WORKERS, " + ".join(modes), VERSION,
                  sys.version.split()[0]),
              "| Filesystem | %s used of %s, %s free |" % (human(du.used), human(du.total), human(du.free))]
        if self.mapped:
            total = sum(g["bytes"] for g in self.aggs.values())
            old = sum(g["old_bytes"] for g in self.aggs.values())
            L.append("| **Total in this location** | **%s**, %s entries |" % (human(total), format(self.entries, ",")))
            L.append("| Not modified in > %d days | %s (%s) |" % (OLD_DAYS, human(old), pct(old, total)))
        L.append("")
        reasons = self.incomplete_reasons()
        if reasons:
            L += ["> **Warning: results are incomplete.**"] + ["> - %s" % md(r) for r in reasons] + [""]

        if a.clean:
            cl = self.clean
            L += ["## Clean (top level of the location only)", ""]
            L.append("- Empty top-level folders (no files anywhere inside, unchanged >= %d days): %d"
                     % (EMPTY_DIR_MIN_AGE_DAYS, len(cl["tops"])))
            L.append("- Stale temp / interrupted-transfer files (unchanged >= %d days): %s, %s"
                     % (TEMP_FILE_MIN_AGE_DAYS, format(cl["temps_found"], ","), human(cl["temp_bytes"])))
            if cl["not_done"]:
                L.append("- **Nothing removed**: %s." % cl["not_done"])
            elif cl["tops"] or cl["temps_found"]:
                L.append("- Removed %d top-level folders%s and %s temp files (%s freed); %s could not be removed."
                         % (len(cl["tops_removed"]),
                            (" (" + ", ".join("`%s`" % md(t) for t in cl["tops_removed"][:20]) + ")")
                            if cl["tops_removed"] else "",
                            format(cl["temps_removed"], ","), human(cl["freed"]), format(cl["failed"], ",")))
            if cl["aborted"]:
                L.append("- **Cleaning stopped early**: %s" % md(cl["aborted"]))
            if cl["recent"]:
                L.append("- Kept (empty, but changed within %d days): %s"
                         % (EMPTY_DIR_MIN_AGE_DAYS, ", ".join("`%s`" % md(t) for t in cl["recent"][:20])))
            if cl["inner"]:
                L += ["- **Reported only, not removed**: %s empty folders inside folders that have content:"
                      % format(len(cl["inner"]), ","), "",
                      "| Top-level folder | Empty folders inside |", "|---|---:|"]
                for k, v in cl["inner_per_top"].most_common(TOPN):
                    L.append("| %s | %s |" % (md(k), format(v, ",")))
                L.append("")
            L += ["- Every item, with its result: [cleaned.tsv](cleaned.tsv)", ""]

        if self.mapped:
            self._map_reports(L)

        if a.dupcheck:
            ds = self.dup_stats
            L += ["## Duplicates", ""]
            L.append("- Files >= %s compared byte-for-byte (BLAKE2b). Hard links are not counted. Files that "
                     "changed while being read are left out. Nothing was deleted." % human(DUP_MIN_SIZE))
            L.append("- **%s groups, %s extra copies, %s reclaimable** if one copy of each is kept."
                     % (format(ds["groups"], ","), format(ds["copies"], ","), human(ds["wasted"])))
            L.append("- The 'first' copy in the list is simply the first alphabetically, not a recommendation. "
                     "Full list: [duplicates.tsv](duplicates.tsv)")
            with atomic_text(os.path.join(out, "duplicates.tsv")) as fh:
                fh.write("group\tsize_bytes\tsize\tcopies\treclaimable_bytes\trole\tpath\n")
                for gi, (s, rels) in enumerate(self.dup_groups, 1):
                    for j, rel in enumerate(rels):
                        fh.write("%d\t%d\t%s\t%d\t%d\t%s\t%s\n" % (
                            gi, s, human(s), len(rels), s * (len(rels) - 1),
                            "first" if j == 0 else "copy", tsv(os.path.join(root, rel))))
            if self.dup_groups:
                L += ["", "| Group | File size | Copies | Reclaimable | Paths (first 3) |",
                      "|---:|---:|---:|---:|---|"]
                for gi, (s, rels) in enumerate(self.dup_groups[:TOPN], 1):
                    L.append("| %d | %s | %d | %s | %s |" % (gi, human(s), len(rels), human(s * (len(rels) - 1)),
                                                            "<br>".join("`%s`" % md(r) for r in rels[:3])))
            L.append("")

        if self.issues and not self.mapped:
            L += ["## Problems met while reading", ""]
            for top, cat, rel, detail in self.issues[:50]:
                L.append("- **%s** `%s` %s" % (cat, md(rel), md(detail)))
            L.append("")

        with atomic_text(os.path.join(out, "REPORT.md")) as fh:
            fh.write("\n".join(L) + "\n")

    def _map_reports(self, L):
        root, out = self.root, self.out
        aggs, kinds = self.aggs, self.kinds
        total = sum(g["bytes"] for g in aggs.values())
        order = sorted(aggs, key=lambda k: aggs[k]["bytes"], reverse=True)
        issues_by_top = collections.defaultdict(list)
        for top, cat, rel, detail in self.issues:
            issues_by_top[top].append((cat, rel, detail))

        L += ["## Map", "",
              "Every file: `inventory.tsv.gz`. Every folder with its total size: [folders.tsv](folders.tsv). "
              "All top-level items: [summary.tsv](summary.tsv).", "",
              "| # | Item | Kind | Size | %% | Files | Main owner | Last modified | >%dd old | Issues | Report |" % OLD_DAYS,
              "|---:|---|---|---:|---:|---:|---|---|---:|---:|---|"]
        with atomic_text(os.path.join(out, "summary.tsv")) as fh:
            fh.write("name\tkind\tbytes\tsize\tpct\tfiles\tdirs\tmain_owner\tnewest_mtime\told_bytes\t"
                     "old_pct\ttop_type\tissues\treport\n")
            for i, name in enumerate(order, 1):
                g = aggs[name]
                kind = kinds.get(name, "?")
                owner = uname(g["owners"].most_common(1)[0][0]) if g["owners"] else "-"
                rep = ("folders/%s.md" % safe_name(name)) if kind == "folder" else ""
                if i <= REPORT_ROWS:
                    L.append("| %d | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |" % (
                        i, md(name), md(kind), human(g["bytes"]), pct(g["bytes"], total), format(g["files"], ","),
                        md(owner), day(g["max_mtime"]), pct(g["old_bytes"], g["bytes"]),
                        format(len(issues_by_top.get(name, [])), ","), ("[open](%s)" % rep) if rep else ""))
                fh.write("\t".join(tsv(x) for x in (
                    name, kind, g["bytes"], human(g["bytes"]), pct(g["bytes"], total), g["files"], g["dirs"],
                    owner, day(g["max_mtime"]), g["old_bytes"], pct(g["old_bytes"], g["bytes"]),
                    g["types"].most_common(1)[0][0] if g["types"] else "-",
                    len(issues_by_top.get(name, [])), rep)) + "\n")
                if kind == "folder":
                    os.makedirs(os.path.join(out, "folders"), exist_ok=True)
                    self._folder_report(name, g, issues_by_top.get(name, []))
        if len(order) > REPORT_ROWS:
            L += ["", "_%s more items: see summary.tsv_" % format(len(order) - REPORT_ROWS, ",")]
        L.append("")

        counts = collections.Counter(i[1] for i in self.issues)
        L += ["## Possible corruption and other problems", "",
              "Compressed files checked: %s (header bytes, BGZF/BAM and xz end-of-file markers, zip index)."
              % format(self.integ_checked, ","), "",
              "| Problem | Count |", "|---|---:|"]
        for k, label in ISSUE_LABELS.items():
            L.append("| %s | %s |" % (label, format(counts[k], ",")))
        L.append("")
        cats = list(ISSUE_LABELS)
        with atomic_text(os.path.join(out, "integrity_issues.tsv")) as fh:
            fh.write("category\tdescription\tpath\tdetail\n")
            for top, cat, rel, detail in sorted(self.issues, key=lambda x: (ISSUE_ORDER.get(x[1], 99), x[2])):
                fh.write("%s\t%s\t%s\t%s\n" % (cat, ISSUE_LABELS.get(cat, cat), tsv(os.path.join(root, rel)),
                                               tsv(detail)))
        per_folder = collections.defaultdict(collections.Counter)
        for top, cat, rel, detail in self.issues:
            if cat != "vanished":
                per_folder[parent_of(rel) or "."][cat] += 1
        rows = sorted(per_folder.items(), key=lambda kv: (-sum(kv[1].values()), kv[0]))
        with atomic_text(os.path.join(out, "corrupted_folders.tsv")) as fh:
            fh.write("folder\ttotal\t" + "\t".join(cats) + "\n")
            for folder, cnt in rows:
                fh.write("%s\t%d\t%s\n" % (tsv(os.path.join(root, folder)), sum(cnt.values()),
                                           "\t".join(str(cnt[k]) for k in cats)))
        if rows:
            L += ["Folders with the most problems (all: [corrupted_folders.tsv](corrupted_folders.tsv); "
                  "every path: [integrity_issues.tsv](integrity_issues.tsv)):", "",
                  "| Folder | Problems | Breakdown |", "|---|---:|---|"]
            for folder, cnt in rows[:TOPN]:
                L.append("| `%s` | %d | %s |" % (md(folder), sum(cnt.values()),
                                                 ", ".join("%s %d" % kv for kv in cnt.most_common())))
            L.append("")

    def _folder_report(self, name, g, issues):
        L = ["# %s" % md(name), "", "| | |", "|---|---|",
             "| Path | `%s` |" % md(os.path.join(self.root, name)),
             "| Disk usage | **%s** (%s bytes) |" % (human(g["bytes"]), format(g["bytes"], ",")),
             "| Files / folders / symlinks | %s / %s / %s |" % (
                 format(g["files"], ","), format(g["dirs"], ","), format(g["links"], ",")),
             "| Owners (by size) | %s |" % (", ".join(
                 "%s %s" % (md(uname(u)), human(b)) for u, b in g["owners"].most_common(5)) or "-"),
             "| Oldest / newest file | %s / %s |" % (day(g["min_mtime"]), day(g["max_mtime"])),
             "| Not modified in > %d days | %s in %s files (%s) |" % (
                 OLD_DAYS, human(g["old_bytes"]), format(g["old_files"], ","), pct(g["old_bytes"], g["bytes"]))]
        if g["hardlink_dup_bytes"]:
            L.append("| Extra hard links to files already counted | %s (not added again) |" % human(g["hardlink_dup_bytes"]))
        L += ["| Problems | %s |" % format(len(issues), ","), ""]
        if g["types"]:
            L += ["## Size by file type", "", "| Type | Size | % | Files |", "|---|---:|---:|---:|"]
            for label, b in g["types"].most_common():
                L.append("| %s | %s | %s | %s |" % (label, human(b), pct(b, g["bytes"]), format(g["type_files"][label], ",")))
            L.append("")
        if g["sub"]:
            L += ["## Largest items inside (top %d)" % TOPN, "", "| Item | Size | % |", "|---|---:|---:|"]
            for sub, b in g["sub"].most_common(TOPN):
                L.append("| %s | %s | %s |" % (md(sub), human(b), pct(b, g["bytes"])))
            if len(g["sub"]) > TOPN:
                L += ["", "_%s more items: see folders.tsv_" % format(len(g["sub"]) - TOPN, ",")]
            L.append("")
        if g["big"]:
            L += ["## Largest files (top %d)" % TOPN, "", "| Size | File |", "|---:|---|"]
            for b, p in sorted(g["big"], reverse=True):
                L.append("| %s | `%s` |" % (human(b), md(p)))
            L.append("")
        if issues:
            cnt = collections.Counter(i[0] for i in issues)
            L += ["## Problems", "", "| Problem | Count |", "|---|---:|"]
            L += ["| %s | %s |" % (ISSUE_LABELS.get(k, k), format(cnt[k], ","))
                  for k in sorted(cnt, key=lambda c: ISSUE_ORDER.get(c, 99))]
            L += ["", "First 30 (all in `integrity_issues.tsv`):", ""]
            for cat, rel, detail in sorted(issues, key=lambda x: (ISSUE_ORDER.get(x[0], 99), x[1]))[:30]:
                L.append("- **%s** `%s` %s" % (cat, md(rel), md(detail)))
            L.append("")
        if g["mounts"]:
            L += ["## Not scanned (other filesystems)", ""] + ["- `%s`" % md(m) for m in g["mounts"][:20]] + [""]
        with atomic_text(os.path.join(self.out, "folders", safe_name(name) + ".md")) as fh:
            fh.write("\n".join(L))

    def print_summary(self):
        ui = self.ui
        ui.rule("Summary")
        if self.mapped:
            total = sum(g["bytes"] for g in self.aggs.values())
            per = collections.Counter(i[0] for i in self.issues if i[1] != "vanished")
            rows = []
            for name in sorted(self.aggs, key=lambda k: self.aggs[k]["bytes"], reverse=True)[:20]:
                g = self.aggs[name]
                rows.append([disp(name), disp(self.kinds.get(name, "?"))[:40], human(g["bytes"]),
                             pct(g["bytes"], total), format(g["files"], ","), day(g["max_mtime"]),
                             format(per.get(name, 0), ",")])
            ui.table("Largest items in %s (total %s)" % (self.root, human(total)),
                     [("Item", "left"), ("Kind", "left"), ("Size", "right"), ("%", "right"),
                      ("Files", "right"), ("Last modified", "left"), ("Problems", "right")], rows)
        if self.dup_stats:
            ui.print("Duplicates: %s reclaimable in %s groups." % (
                human(self.dup_stats["wasted"]), format(self.dup_stats["groups"], ",")))
        for r in self.incomplete_reasons():
            ui.print("WARNING: " + r, "bold yellow")
        ui.print("Reports: %s  (start with REPORT.md)" % self.out, "bold")


# ---- command line
class Stop(Exception):
    def __init__(self, signum):
        Exception.__init__(self, signum)
        self.signum = signum


def _raise_stop(signum, frame):
    raise Stop(signum)


def build_parser():
    head, sep, rest = __doc__.partition("Examples:")
    p = argparse.ArgumentParser(prog="spacehound.py", description=head.strip(), allow_abbrev=False,
                                epilog=sep + rest, formatter_class=argparse.RawDescriptionHelpFormatter)
    d = p.add_argument("-d", "--dir", required=True, metavar="LOCATION",
                       help="location to audit, e.g. /home/user or /mnt/data")
    if argcomplete:
        d.completer = DirectoriesCompleter()
    p.add_argument("--map", action="store_true", help="map folders and files with sizes; read-only (default)")
    p.add_argument("--clean", action="store_true", help="remove empty top-level folders and stale temp files")
    p.add_argument("--dupcheck", action="store_true", help="report duplicate files; read-only")
    p.add_argument("--all", action="store_true", help="--clean, --map and --dupcheck in one scan")
    p.add_argument("-y", "--yes", action="store_true", help="remove without confirmation (--clean/--all)")
    p.add_argument("-V", "--version", action="version", help="show version and copyright", version="%(prog)s " + VERSION + "\n" + COPYRIGHT)
    return p


EXIT_MEANING = {0: "done", 1: "error", 2: "bad command line",
                3: "done, but results are incomplete (see REPORT.md)",
                130: "stopped by Ctrl-C (SIGINT)", 143: "stopped by SIGTERM", 129: "stopped by SIGHUP"}


def make_log_dir():
    """Per-run log folder in cwd (fallback: home)."""
    name = "spacehound_tmp_%s_%d" % (time.strftime("%Y%m%d_%H%M%S"), os.getpid())
    last = None
    for base in (os.getcwd, lambda: os.path.expanduser("~")):
        try:
            path = os.path.join(base(), name)
            os.makedirs(path)
            return path
        except OSError as e:
            last = e
    raise SystemExit("ERROR: cannot create the log folder in the current folder or home: %s" % last)


def _sysinfo_lines(info):
    h, c, m, py = info["host"], info["cpu"], info["memory"], info["python"]
    return ["Host    : %s, %s, kernel %s" % (h["hostname"], h["os"], h["kernel"]),
            "CPU     : %s; %s sockets, %s cores, %s logical CPUs (%s usable here)" % (
                c["model"], c["sockets"] or "?", c["physical_cores"] or "?", c["logical_cpus"],
                c["usable_cpus_for_this_process"]),
            "Memory  : %s total, %s available" % (human(m["total"] or 0), human(m["available"] or 0)),
            "Python  : %s (%s); rich %s, tqdm %s, argcomplete %s" % (
                py["version"], py["executable"], py["rich"] or "-", py["tqdm"] or "-", py["argcomplete"] or "-")]


def _storage_lines(st):
    bd = st.get("block_device") or {}
    lines = ["Path       : %s" % st["path"],
             "Filesystem : %s on %s (mounted at %s)" % (st.get("filesystem", "?"), st.get("source", "?"),
                                                       st.get("mount_point", "?")),
             "Space      : %s total, %s used, %s free; %s of %s inodes free" % (
                 st.get("size", "?"), st.get("used", "?"), st.get("free_for_user", "?"),
                 format(st.get("inodes_free") or 0, ","), format(st.get("inodes_total") or 0, ","))]
    if bd:
        lines.append("Device     : %s (%s), %s, %s" % (bd.get("disk"), bd.get("model") or "model unknown",
                                                      bd.get("type"), bd.get("size") or "?"))
    if st.get("network_filesystem"):
        lines.append("Note       : network filesystem; metadata scans are slower than on local disks")
    if st.get("other_filesystems_mounted_inside"):
        lines.append("Not scanned: %d other filesystems mounted inside (listed in system_info.json)"
                     % len(st["other_filesystems_mounted_inside"]))
    return lines


def finish_run(ui, mlog, monitor, audit, log_dir, t_start, code):
    """Log end-of-run summary, merge logs into run.log, remove the log folder."""
    if monitor is not None:
        monitor.stop()
    end = time.time()
    lines = ["finished %s (UTC %s)" % (fmt_time(end, "%Y-%m-%d %H:%M:%S %Z"), utc_stamp(end)),
             "duration %s" % hms(end - t_start),
             "exit code %d: %s" % (code, EXIT_MEANING.get(code, "?"))]
    try:
        import resource
        me, kids = resource.getrusage(resource.RUSAGE_SELF), resource.getrusage(resource.RUSAGE_CHILDREN)
        lines.append("CPU time: main process %.1f s user + %.1f s system; worker processes %.1f s user + %.1f s system"
                     % (me.ru_utime, me.ru_stime, kids.ru_utime, kids.ru_stime))
        lines.append("peak memory: main process %s, largest worker %s" % (human(me.ru_maxrss * 1024),
                                                                          human(kids.ru_maxrss * 1024)))
    except Exception:
        pass
    if audit is not None and audit.aggs:
        lines.append("entries scanned %s, total size %s" % (
            format(audit.entries, ","), human(sum(g["bytes"] for g in audit.aggs.values()))))
        counts = collections.Counter(i[1] for i in audit.issues)
        if counts:
            lines.append("problems: " + ", ".join("%s %s" % (k, format(v, ",")) for k, v in
                                                   sorted(counts.items(), key=lambda kv: ISSUE_ORDER.get(kv[0], 99))))
        if audit.clean:
            cl = audit.clean
            lines.append("clean: %d top-level folders and %s temp files removed (%s), %s failed%s" % (
                len(cl["tops_removed"]), format(cl["temps_removed"], ","), human(cl["freed"]),
                format(cl["failed"], ","), (" (%s)" % cl["not_done"]) if cl["not_done"] else ""))
        if audit.dup_stats:
            lines.append("duplicates: %s groups, %s reclaimable" % (
                format(audit.dup_stats["groups"], ","), human(audit.dup_stats["wasted"])))
        for r in audit.incomplete_reasons():
            lines.append("incomplete: " + r)
    if audit is not None and audit.out and os.path.isdir(audit.out):
        for dirpath, _, files in os.walk(audit.out):
            for f in sorted(files):
                p = os.path.join(dirpath, f)
                try:
                    lines.append("written: %s (%s)" % (p, human(os.path.getsize(p))))
                except OSError:
                    pass
    if mlog.error:
        lines.append("WARNING: the main log could not be fully written: %s" % mlog.error)
    for line in lines:
        mlog.write("END", line)
    mlog.close()

    dest_dir = audit.out if (audit is not None and audit.out and os.path.isdir(audit.out)) else log_dir
    dest = os.path.join(dest_dir, "run.log")
    try:
        n = merge_logs(log_dir, dest)
        if dest_dir != log_dir:
            info = os.path.join(log_dir, "system_info.json")
            if os.path.exists(info):
                with open(info, encoding="utf-8") as src, atomic_text(os.path.join(dest_dir, "system_info.json")) as dst:
                    shutil.copyfileobj(src, dst)
            shutil.rmtree(log_dir)
        ui.b.message("Finished in %s, exit code %d (%s). Log: %s (merged from %d process logs)"
                     % (hms(end - t_start), code, EXIT_MEANING.get(code, "?"), dest, n))
    except Exception as e:
        ui.b.message("Finished in %s, exit code %d. Could not merge the logs (%s); the separate logs are in %s"
                     % (hms(end - t_start), code, e, log_dir))
    return code


def main():
    """Entry point: capture, scan, modes, reports, log merge."""
    parser = build_parser()
    if argcomplete:
        try:
            argcomplete.autocomplete(parser)
        except Exception:
            if os.environ.get("_ARGCOMPLETE"):  # never run during completion
                os._exit(1)
    args = parser.parse_args()
    if args.all:
        args.clean = args.map = args.dupcheck = True
    if not (args.map or args.clean or args.dupcheck):
        args.map = True
    if args.yes and not args.clean:
        parser.error("-y only applies to --clean or --all")

    for stream in (sys.stdout, sys.stderr):  # unencodable names
        try:
            stream.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError):
            pass

    t_start = time.time()
    log_dir = make_log_dir()
    mlog = ProcLog(os.path.join(log_dir, "main.log"), "main")
    ui = UI(make_backend(), mlog)
    audit = Audit(args, ui, log_dir)
    monitor = pool = None
    code = 1
    signal.signal(signal.SIGTERM, _raise_stop)
    if hasattr(signal, "SIGHUP") and signal.getsignal(signal.SIGHUP) is not signal.SIG_IGN:
        signal.signal(signal.SIGHUP, _raise_stop)  # stays ignored under nohup
    try:
        ui.panel("spacehound.py v%s" % VERSION,
                 ["Started : %s" % fmt_time(t_start, "%Y-%m-%d %H:%M:%S %Z"),
                  "Command : %s" % " ".join(sys.argv),
                  "Log     : %s  (live status: status.txt; display: %s)" % (log_dir, ui.b.name)])
        ui.rule("System")
        info = collect_system_info(sys.argv)
        for section, data in info.items():
            mlog.write("INFO", "system.%s: %s" % (section, json.dumps(data, default=str)))
        for line in _sysinfo_lines(info):
            ui.print(line)

        audit.preflight()

        ui.rule("Storage")
        info["storage"] = collections.OrderedDict([("location", storage_info_for(audit.root)),
                                                   ("reports", storage_info_for(audit.out)),
                                                   ("logs", storage_info_for(log_dir))])
        mlog.write("INFO", "storage: %s" % json.dumps(info["storage"], default=str))
        with atomic_text(os.path.join(log_dir, "system_info.json")) as fh:
            json.dump(info, fh, indent=2, default=str)
        for line in _storage_lines(info["storage"]["location"]):
            ui.print(line)
        modes = [m for m, on in (("clean", args.clean), ("map", args.map), ("dupcheck", args.dupcheck)) if on]
        ui.panel("Run", ["Location: %s" % audit.root, "Modes   : %s" % " -> ".join(modes),
                         "Workers : %d" % WORKERS, "Reports : %s" % audit.out])

        monitor = Monitor(log_dir, ui)
        ui.monitor = monitor
        monitor.start()
        pool = ProcessPoolExecutor(max_workers=WORKERS, mp_context=multiprocessing.get_context("forkserver"),
                                   initializer=worker_init, initargs=(log_dir,))
        ui.start()
        try:
            audit.do_walk(pool)  # single scan for all modes
            if args.clean:
                audit.do_clean()
            if args.map:
                audit.finish_map(pool)
            if args.dupcheck:
                audit.do_dupcheck(pool)
        finally:
            ui.stop()
        pool.shutdown(wait=True)
        pool = None
        audit.write_reports()
        audit.print_summary()
        ui.save(audit.out)
        code = 3 if audit.incomplete_reasons() else 0
    except SystemExit as e:  # preflight failure
        ui.stop()
        ui.error(str(e.code).replace("ERROR: ", "", 1))
        code = 1
    except (KeyboardInterrupt, Stop) as e:
        signum = getattr(e, "signum", signal.SIGINT)
        stop_pool(pool)
        ui.stop()
        ui.warn("stopped (%s). Workers stopped; no reports written. Anything --clean already removed is "
                "logged in cleaned.tsv in the report folder." % signal.Signals(signum).name)
        if audit.out:
            shutil.rmtree(os.path.join(audit.out, ".inventory_parts"), ignore_errors=True)
        code = 128 + int(signum)
    except BrokenProcessPool:
        stop_pool(pool)
        ui.stop()
        ui.error("a worker process died unexpectedly (out of memory?). No reports written.")
        code = 1
    except BrokenPipeError:
        stop_pool(pool)
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
        except OSError:
            pass
        code = 1
    except OSError as e:
        stop_pool(pool)
        ui.stop()
        ui.error("%s. Partial output, if any, is in %s" % (err_text(e), audit.out or log_dir))
        code = 1
    except Exception:
        stop_pool(pool)
        ui.stop()
        mlog.write("ERROR", traceback.format_exc())
        ui.error("unexpected internal error (the full traceback is in run.log): %s" % sys.exc_info()[1])
        code = 1
    with signals_held():  # final log/merge is not interruptible
        code = finish_run(ui, mlog, monitor, audit, log_dir, t_start, code)
    # Skip interpreter teardown (CPython 3.8 pool noise; workers stuck in the kernel).
    # Forkserver and workers exit via PDEATHSIG.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.flush()
        except Exception:
            pass
    os._exit(code)


if __name__ == "__mp_main__":
    # Loaded by the forkserver: tie it to the main process.
    die_with_parent()

if __name__ == "__main__":
    main()
