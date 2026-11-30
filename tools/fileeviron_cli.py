#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Vladimir Lazov
# SPDX-License-Identifier: Apache-2.0
"""FileEviron CLI - read-only consumer of the FileEviron Observation canonical
observation stream: --version, --help, status, health, event <event_id>,
process <pid>.

This tool never writes to, signals, or modifies the observation daemon or
its data files. It only reads: the lock file's metadata, /proc/locks and
/proc/<pid>/{comm,status} (daemon liveness, no sudo), and the observations
file through its own bounded reader (regular files only, opened
non-blocking, lines longer than MAX_LINE_BYTES treated as corrupt). The
default file is the daemon's fixed output path; --file PATH reads a copy.

The file holds two kinds of lines: observations (they carry "action") and
service records (they carry "status": STARTED, DROPPED, LIMIT_REACHED,
STOPPED). Each daemon run writes STARTED (event_id 0) as its first record;
after a failed write of an earlier run, that record can continue the earlier
run's incomplete line. event_id is unique only within a run. Lines before
the first STARTED were written by an earlier version without service
records.
"""
import argparse
import errno
import json
import os
import stat
import sys
import time

# --- Configuration ----------------------------------------------------------
OBSERVATIONS_DEFAULT = "/var/lib/fileeviron-observation/observations.jsonl"
OBSERVATIONS = OBSERVATIONS_DEFAULT   # replaced by --file PATH in main()
LOCK_PATH = "/run/fileeviron-observation.lock"
DAEMON_COMM = "fileeviron-obs"      # the daemon's process name (PR_SET_NAME)
SCHEMA_VERSION = 1
CLI_VERSION = "0.1.0-preview"

# Exit codes. 77 (EX_NOPERM) is used only for "the observations file could
# not be read because of permissions"; 2 is left unused (argparse's own
# usage-error code, which this CLI maps to 1).
EXIT_OK = 0
EXIT_ERROR = 1
EXIT_ACCESS = 77

# How stale observations.jsonl's mtime may be before health considers the
# observation system non-fresh. A placeholder default for v0.1 - freshness
# is judged by file mtime only (never ts_ns; that clock domain is
# kernel-derived and unconfirmed as Unix time, per the schema doc).
FRESHNESS_THRESHOLD_SECONDS = 120

# event/process: backward-scan defaults. scan-limit is a MAXIMUM, not a
# required read - both commands stop as soon as the answer is found.
DEFAULT_SCAN_LIMIT_MB = 64
MAX_SCAN_LIMIT_MB = 4096          # upper bound for --scan-limit
MAX_PROCESS_LIMIT = 10000         # upper bound for process --limit
MAX_EVENT_MATCHES = 1000          # event --all stops after this many matches
MAX_LINE_BYTES = 64 * 1024        # a longer line is corrupt and skipped
_SCAN_CHUNK_SIZE = 1024 * 1024    # 1MB read granularity

# --- Display name ------------------------------------------------------------
# The public launcher (tools/fileeviron) execs this script and passes its own
# basename through FILEEVIRON_PROG_NAME, so the displayed program name
# follows the launcher if it is ever renamed. Falls back to
# os.path.basename(sys.argv[0]) when this script is run directly.
PROG_NAME = os.environ.get("FILEEVIRON_PROG_NAME") or os.path.basename(sys.argv[0])


# --- ANSI color helpers ------------------------------------------------------
class _C:
    GREEN = "\033[32m"
    RED = "\033[31m"
    YELLOW = "\033[33m"
    BOLD = "\033[1m"
    RESET = "\033[0m"


def _c(text, color, enabled):
    if not enabled:
        return text
    return "%s%s%s" % (color, text, _C.RESET)


# --- Errors -----------------------------------------------------------------
class AccessError(Exception):
    """The observations file exists but may not be read (EACCES/EPERM)."""


class ReadError(Exception):
    """The observations file could not be read for any other reason."""


# --- Display sanitizing -----------------------------------------------------
# Human-readable output shows these code points escaped as \uXXXX: C0 and
# DEL, C1, text-direction controls, invisible characters, and lone
# surrogates. --json output is not affected (json.dumps escapes non-ASCII).
_BIDI = frozenset([0x061C, 0x200E, 0x200F] + list(range(0x202A, 0x202F))
                  + list(range(0x2066, 0x206A)))
_INVISIBLE = frozenset([0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF])


def safe(value):
    s = value if isinstance(value, str) else str(value)
    out = []
    for ch in s:
        o = ord(ch)
        if (o < 0x20 or o == 0x7F or 0x80 <= o <= 0x9F or o in _BIDI
                or o in _INVISIBLE or 0xD800 <= o <= 0xDFFF):
            out.append("\\u%04x" % o)
        else:
            out.append(ch)
    return "".join(out)


# --- Daemon liveness --------------------------------------------------------
def daemon_alive(lock_path=None, proc_root="/proc"):
    """The daemon is alive only if exactly one process holds a FLOCK on the
    lock file's inode (per /proc/locks), and that process is named
    DAEMON_COMM and has real uid 0. Any doubt, including an unreadable or
    malformed /proc file, means not alive. No sudo."""
    lock_path = lock_path or LOCK_PATH
    try:
        st = os.stat(lock_path)
    except OSError:
        return False
    major, minor, ino = os.major(st.st_dev), os.minor(st.st_dev), st.st_ino
    try:
        with open(os.path.join(proc_root, "locks"), "rb") as f:
            locks = f.read(4 * 1024 * 1024).decode("ascii")
    except (OSError, UnicodeDecodeError):
        return False
    holders = []
    for line in locks.split("\n"):
        if not line.strip():
            continue
        fields = line.split()
        if len(fields) < 6:
            return False
        if fields[1] == "->":           # a waiting request, not a holder
            continue
        if fields[1] in ("LEASE", "DELEG", "ACCESS", "UNKNOWN"):
            continue                    # other lock kinds the kernel lists; never the daemon's flock
        if fields[1] not in ("FLOCK", "POSIX", "OFDLCK"):
            return False
        if fields[1] != "FLOCK":
            continue
        parts = fields[5].split(":")
        if len(parts) != 3:
            return False
        try:
            l_major, l_minor, l_ino = int(parts[0], 16), int(parts[1], 16), int(parts[2], 10)
            l_pid = int(fields[4])
        except ValueError:
            return False
        if (l_major, l_minor, l_ino) == (major, minor, ino):
            holders.append(l_pid)
    if len(holders) != 1 or holders[0] <= 0:
        return False
    pid_dir = os.path.join(proc_root, str(holders[0]))
    try:
        with open(os.path.join(pid_dir, "comm"), "rb") as f:
            comm = f.read(64).decode("utf-8")
        with open(os.path.join(pid_dir, "status"), "rb") as f:
            status = f.read(64 * 1024).decode("utf-8", errors="replace")
    except (OSError, UnicodeDecodeError):
        return False
    if comm.rstrip("\n") != DAEMON_COMM:
        return False
    for sline in status.split("\n"):
        if sline.startswith("Uid:"):
            uids = sline.split()[1:]
            return len(uids) >= 1 and uids[0] == "0"
    return False


# --- Observations file access -----------------------------------------------
class ObsFile(object):
    """The observations file, opened O_RDONLY|O_NONBLOCK|O_CLOEXEC (a FIFO
    never blocks the open) and accepted only if fstat says it is a regular
    file. open() returns None only when the file does not exist."""

    def __init__(self, fd, st):
        self.fd = fd
        self.size = st.st_size
        self.mtime = st.st_mtime

    @staticmethod
    def open(path):
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
        except FileNotFoundError:
            return None
        except OSError as e:
            if e.errno in (errno.EACCES, errno.EPERM):
                raise AccessError(path)
            raise ReadError("%s: %s" % (path, e.strerror or e))
        try:
            st = os.fstat(fd)
        except OSError as e:
            os.close(fd)
            raise ReadError("%s: %s" % (path, e.strerror or e))
        if not stat.S_ISREG(st.st_mode):
            os.close(fd)
            raise ReadError("%s: not a regular file" % path)
        return ObsFile(fd, st)

    def pread(self, n, offset):
        try:
            return os.pread(self.fd, n, offset)
        except OSError as e:
            raise ReadError("%s" % (e.strerror or e))

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


_INT_FIELDS = ("schema_version", "event_id", "ts_ns", "pid", "proc_start_time",
               "uid", "ppid", "ino", "dev", "bytes",
               "dropped_total", "dropped_new", "invalid_total", "invalid_new",
               "output_bytes", "exit_code")
_INT_OR_NULL_FIELDS = ("entropy_sample_score", "free_bytes")
_STR_FIELDS = ("comm", "action", "identity", "path", "path2",
               "status", "daemon_version", "reason")
# Observation flags: present only when true.
FLAG_FIELDS = ("path_truncated", "path_read_error", "path_lossy",
               "path2_truncated", "path2_read_error", "path2_lossy", "comm_lossy")
SERVICE_STATUSES = ("STARTED", "DROPPED", "LIMIT_REACHED", "STOPPED")
_PROCESS_FIELDS = ("pid", "proc_start_time", "uid", "ppid", "comm", "action")


def is_service(rec):
    return "status" in rec


def parse_record(raw):
    """One raw line (bytes, without its newline) -> dict, or None if the
    line is corrupt: longer than MAX_LINE_BYTES, not strict UTF-8, not JSON
    (including nesting too deep for the decoder), not an object, a known
    field of the wrong type (integers must be int, never bool; strings must
    be str; entropy_sample_score and free_bytes are int or null; a flag
    must be true), a service record with an unknown status or with process
    or action fields, or a flag on a service record. Unknown fields are
    ignored, so schema growth never breaks this CLI."""
    if len(raw) > MAX_LINE_BYTES:
        return None
    try:
        rec = json.loads(raw.decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    if not isinstance(rec, dict):
        return None
    for f in _INT_FIELDS:
        if f in rec and type(rec[f]) is not int:
            return None
    for f in _INT_OR_NULL_FIELDS:
        if f in rec and rec[f] is not None and type(rec[f]) is not int:
            return None
    for f in _STR_FIELDS:
        if f in rec and type(rec[f]) is not str:
            return None
    for f in FLAG_FIELDS:
        if f in rec and rec[f] is not True:
            return None
    if is_service(rec):
        if rec["status"] not in SERVICE_STATUSES:
            return None
        if any(f in rec for f in _PROCESS_FIELDS) or any(f in rec for f in FLAG_FIELDS):
            return None
    return rec


def record_flags(rec):
    """Names of the flags set on an observation, in schema order."""
    return [f for f in FLAG_FIELDS if rec.get(f) is True]


def last_line(of):
    """Last line of the file (after stripping one trailing newline), read
    backward from EOF; at most MAX_LINE_BYTES + 1 bytes are read. Returns
    (raw_bytes or None, oversize). None means no non-empty last line."""
    size = of.size
    if size == 0:
        return None, False
    want = min(size, MAX_LINE_BYTES + 2)
    tail = of.pread(want, size - want)
    if tail.endswith(b"\n"):
        tail = tail[:-1]
    nl = tail.rfind(b"\n")
    if nl >= 0:
        line = tail[nl + 1:]
    elif want < size:
        return None, True           # no newline within the limit: oversize line
    else:
        line = tail
    if not line.strip():
        return None, False
    return line, False


def line_count(of):
    """Number of newline bytes in the file, counted in bounded chunks."""
    n = 0
    off = 0
    while off < of.size:
        chunk = of.pread(min(_SCAN_CHUNK_SIZE, of.size - off), off)
        if not chunk:
            break
        n += chunk.count(b"\n")
        off += len(chunk)
    return n


def human_size(n):
    if n is None:
        return "n/a"
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024.0 or unit == "TB":
            return "%.1f %s" % (n, unit) if unit != "B" else "%d %s" % (n, unit)
        n /= 1024.0


def summarize_record(d, fields):
    """Compact one-line summary of a parsed JSONL record, using only the
    fields the caller asks for - silently skips any that are absent, so an
    older/newer record shape never breaks rendering."""
    if not isinstance(d, dict):
        return "none available"
    parts = ["%s=%s" % (f, safe(d[f])) for f in fields if f in d]
    return " ".join(parts) if parts else "none available"


def validate_int_range(raw, min_v, max_v, error_message, example_cmd):
    """Strict integer validation - no silent coercion (e.g. "5.0" is
    correctly rejected, never truncated to 5). Returns (value, None) on
    success, or (None, [error_line, example_line]) on failure, ready to be
    written one-per-line to stderr by the caller."""
    try:
        v = int(raw)
    except (ValueError, TypeError):
        return None, [error_message, "Example: %s" % example_cmd]
    if v < min_v or (max_v is not None and v > max_v):
        return None, [error_message, "Example: %s" % example_cmd]
    return v, None


# --- reverse_scan: shared backward-chunked reader for event/process --------
def reverse_scan(path, scan_limit_bytes, match_fn, stop_after=None,
                  stop_after_chunk_with_match=False, stop_fn=None):
    """Scan `path` backward from EOF in _SCAN_CHUNK_SIZE chunks, testing
    each successfully-parsed JSON line against match_fn(record) in strict
    newest-to-oldest order. Never reads the whole file unless it has to.

    A line that straddles a chunk boundary is carried forward (as raw
    bytes) into the next, older chunk read rather than guessed at. The
    carried fragment never grows past MAX_LINE_BYTES: a longer line is
    dropped as it is read and counted once as unparseable.

    Two independent, mutually exclusive-in-practice terminal conditions:
      - file_exhausted:     scan reached absolute offset 0 (whole file read)
      - scan_limit_reached: scan hit scan_limit_bytes before offset 0

    stop_after: stop as soon as this many matches have been collected.
    stop_after_chunk_with_match: once a chunk yields >=1 match, finish
      processing that chunk's remaining (older) lines, then stop - never
      read a further, older chunk just to look for more. Used by `event`'s
      default (non---all) duplicate check: cheap, does not force a full
      scan just to count how many times an event_id repeats.

    stop_fn: a run boundary. The first (newest) record for which
      stop_fn(record) is true is tested against match_fn like any other
      line, then the scan stops; it is returned as `boundary`, and
      `older_before_boundary` tells whether any older, non-empty data
      exists before it in the file.

    Scan bookkeeping (scan_bytes, file_exhausted, scan_limit_reached,
    skipped_unparseable) is CLI response metadata only - it is never
    written to observations.jsonl.

    Returns (matches, scan_bytes, file_exhausted, scan_limit_reached,
    skipped_unparseable, boundary, older_before_boundary). matches is
    newest-first. A missing file returns an empty result; any other read
    problem raises AccessError/ReadError.
    """
    matches = []
    skipped_unparseable = 0
    scan_bytes = 0
    file_exhausted = False
    scan_limit_reached = False
    boundary = None
    older_before_boundary = False

    of = ObsFile.open(path)
    if of is None:
        return matches, scan_bytes, False, False, skipped_unparseable, None, False

    with of:
        size = of.size
        if size == 0:
            return matches, 0, True, False, skipped_unparseable, None, False

        offset = size
        carry = b""         # partial line fragment left over from the newer chunk's start
        oversize = False    # inside a line already known to exceed MAX_LINE_BYTES

        while offset > 0:
            if stop_after is not None and len(matches) >= stop_after:
                break

            remaining_budget = scan_limit_bytes - scan_bytes
            if remaining_budget <= 0:
                scan_limit_reached = True
                break

            read_size = min(_SCAN_CHUNK_SIZE, offset, remaining_budget)
            offset -= read_size
            chunk = of.pread(read_size, offset)
            if len(chunk) != read_size:
                raise ReadError("%s: short read" % path)
            scan_bytes += read_size

            if oversize:
                nl = chunk.rfind(b"\n")
                if nl < 0:
                    if offset == 0:
                        skipped_unparseable += 1
                        oversize = False
                        file_exhausted = True
                    continue
                skipped_unparseable += 1
                oversize = False
                chunk = chunk[:nl + 1]

            data = chunk + carry
            lines = data.split(b"\n")

            if offset > 0:
                # lines[0] may be an incomplete line whose true start is
                # further left (older) - defer it to the next read.
                carry = lines[0]
                lines = lines[1:]
                if len(carry) > MAX_LINE_BYTES:
                    carry = b""
                    oversize = True
            else:
                carry = b""
                file_exhausted = True

            chunk_had_match = False
            for idx in range(len(lines) - 1, -1, -1):
                raw = lines[idx]
                if not raw.strip():
                    continue
                rec = parse_record(raw)
                if rec is None:
                    skipped_unparseable += 1
                    continue
                if match_fn(rec):
                    matches.append(rec)
                    chunk_had_match = True
                if stop_fn is not None and stop_fn(rec):
                    boundary = rec
                    older_before_boundary = (offset > 0 or bool(carry.strip())
                                             or any(l.strip() for l in lines[:idx]))
                    break
                if stop_after is not None and len(matches) >= stop_after:
                    break

            if boundary is not None:
                break
            if stop_after is not None and len(matches) >= stop_after:
                break
            if stop_after_chunk_with_match and chunk_had_match:
                break

    return (matches, scan_bytes, file_exhausted, scan_limit_reached, skipped_unparseable,
            boundary, older_before_boundary)


CANONICAL_EVENT_FIELDS = [
    "schema_version", "event_id", "ts_ns", "pid", "proc_start_time", "uid",
    "ppid", "comm", "action", "identity", "ino", "dev", "bytes",
    "entropy_sample_score", "path", "path2",
] + list(FLAG_FIELDS)

SERVICE_FIELDS = [
    "schema_version", "event_id", "ts_ns", "status", "daemon_version",
    "dropped_total", "dropped_new", "invalid_total", "invalid_new",
    "reason", "output_bytes", "free_bytes", "exit_code",
]


def _is_started(rec):
    return rec.get("status") == "STARTED"


# --- latest run (shared by status and health) -----------------------------
def gather_run(scan_limit_bytes=DEFAULT_SCAN_LIMIT_MB * 1024 * 1024):
    """Service records of the latest run: scans backward from EOF to the
    last STARTED (or the scan limit / start of file). Returns a dict with
    the STARTED record (None if not found), the newest DROPPED,
    LIMIT_REACHED and STOPPED of that run, the newest service record of the
    run, whether the file holds older data before that STARTED, and the
    scan metadata."""
    matches, scan_bytes, exhausted, limited, skipped, boundary, older = reverse_scan(
        OBSERVATIONS, scan_limit_bytes, is_service, stop_fn=_is_started)

    def newest(status):
        for r in matches:
            if r.get("status") == status:
                return r
        return None

    return {
        "started": boundary,
        "last_dropped": newest("DROPPED"),
        "limit_reached": newest("LIMIT_REACHED"),
        "stopped": newest("STOPPED"),
        "last_service_record": matches[0] if matches else None,
        "earlier_data_in_file": older if boundary is not None else None,
        "lookup": {
            "scan_limit_mb": scan_limit_bytes // (1024 * 1024),
            "scan_bytes": scan_bytes,
            "file_exhausted": exhausted,
            "scan_limit_reached": limited,
            "skipped_unparseable": skipped,
        },
    }


# --- status ---------------------------------------------------------------
def _read_last_record(of):
    """(record or None, last_line_corrupt)."""
    line, oversize = last_line(of)
    if oversize:
        return None, True
    if line is None:
        return None, False
    rec = parse_record(line)
    return rec, rec is None


def gather_status():
    alive = daemon_alive()

    obs = {"exists": False, "size_bytes": None, "line_count_approx": None,
           "last_observation": None}
    last_corrupt = False
    run = None
    of = ObsFile.open(OBSERVATIONS)
    if of is not None:
        with of:
            obs["exists"] = True
            obs["size_bytes"] = of.size
            obs["line_count_approx"] = line_count(of)
            obs["last_observation"], last_corrupt = _read_last_record(of)
        run = gather_run()

    return {
        "fileeviron_version": CLI_VERSION,
        "schema_version": SCHEMA_VERSION,
        "daemon_alive": alive,
        "observations": obs,
        "run": run,
    }, last_corrupt


_SERVICE_SUMMARY = {
    "STARTED": ["event_id", "daemon_version", "ts_ns"],
    "DROPPED": ["event_id", "dropped_total", "dropped_new", "invalid_total", "invalid_new"],
    "LIMIT_REACHED": ["event_id", "reason", "output_bytes", "free_bytes"],
    "STOPPED": ["event_id", "dropped_total", "invalid_total", "exit_code"],
}


def _summary(rec):
    """One-line summary of a record of either kind."""
    if isinstance(rec, dict) and is_service(rec):
        return "service record %s %s" % (safe(rec["status"]),
                                         summarize_record(rec, _SERVICE_SUMMARY[rec["status"]]))
    return summarize_record(rec, ["action", "identity", "pid", "comm", "ts_ns"])


def render_status_human(d, color, last_corrupt):
    ok = lambda b: _c("yes", _C.GREEN, color) if b else _c("no", _C.RED, color)

    print(_c("FileEviron status", _C.BOLD, color))
    print("  Daemon (%s):  %s" % (DAEMON_COMM, ok(d["daemon_alive"])))
    print("  Schema version:     v%d" % d["schema_version"])
    print("  FileEviron version: %s" % d["fileeviron_version"])
    print("")

    obs = d["observations"]
    print("  Observations: %s" % safe(OBSERVATIONS))
    if obs["exists"]:
        lc = obs["line_count_approx"]
        print("    exists=%s size=%s lines(approx)=%s" %
              (ok(True), human_size(obs["size_bytes"]), lc if lc is not None else "n/a"))
        if last_corrupt:
            print("    last: unparseable (1 corrupt line skipped)")
        else:
            print("    last: %s" % _summary(obs["last_observation"]))
        run = d["run"]
        print("")
        print("  Latest run:")
        if run["started"] is None:
            where = ("in the file" if run["lookup"]["file_exhausted"]
                     else "in the last %d MB" % run["lookup"]["scan_limit_mb"])
            print("    %s" % _c("no STARTED record %s" % where, _C.YELLOW, color))
        else:
            print("    STARTED:       %s" % summarize_record(run["started"], _SERVICE_SUMMARY["STARTED"]))
        for key, status in (("last_dropped", "DROPPED"), ("limit_reached", "LIMIT_REACHED"),
                            ("stopped", "STOPPED")):
            rec = run[key]
            label = "%s:" % status
            if rec is None:
                print("    %-14s none" % label)
            else:
                print("    %-14s %s" % (label, summarize_record(rec, _SERVICE_SUMMARY[status])))
        if run["earlier_data_in_file"]:
            print("    note: the file also holds earlier runs or pre-revision records")
    else:
        print("    %s" % _c("not found", _C.YELLOW, color))


def cmd_status(args):
    data, last_corrupt = gather_status()
    if args.json:
        print(json.dumps(data))
        return EXIT_OK
    color = (not args.no_color) and sys.stdout.isatty()
    render_status_human(data, color, last_corrupt)
    return EXIT_OK


# --- health ---------------------------------------------------------------
def gather_health():
    """Deliberately inspects only the daemon's lock and the observation
    stream; health must never depend on anything else. The newest service
    record of the latest run counts: a run whose newest service record is
    LIMIT_REACHED or STOPPED has ended, which is unhealthy; DROPPED is
    reported as a warning."""
    alive = daemon_alive()

    last_obs = None
    mtime = None
    obs_exists = False
    run = None
    of = ObsFile.open(OBSERVATIONS)
    if of is not None:
        with of:
            obs_exists = True
            last_obs, _ = _read_last_record(of)
            mtime = of.mtime
        run = gather_run()
    schema_readable = isinstance(last_obs, dict) and last_obs.get("schema_version") == SCHEMA_VERSION

    age = (time.time() - mtime) if mtime is not None else None
    fresh = (age is not None) and (age <= FRESHNESS_THRESHOLD_SECONDS)

    last_service = run["last_service_record"] if run else None
    run_ended = isinstance(last_service, dict) and last_service.get("status") in ("LIMIT_REACHED", "STOPPED")

    healthy = alive and obs_exists and schema_readable and fresh and not run_ended

    reasons = []
    warnings = []
    if not alive:
        reasons.append("daemon not running")
    if not obs_exists:
        reasons.append("observations.jsonl missing")
    elif not schema_readable:
        reasons.append("observations.jsonl last record unreadable or wrong schema_version")
    elif not fresh:
        reasons.append("observations.jsonl mtime is stale (age %.0fs > threshold %ds)"
                        % (age if age is not None else -1, FRESHNESS_THRESHOLD_SECONDS))
    if run_ended:
        if last_service["status"] == "STOPPED":
            reasons.append("latest run has ended (STOPPED, exit_code %s)" % last_service.get("exit_code"))
        else:
            reasons.append("latest run reached an output limit (LIMIT_REACHED, reason %s)"
                           % safe(last_service.get("reason")))
    if run is not None:
        if run["started"] is None:
            warnings.append("no STARTED record found for the latest run")
        if run["last_dropped"] is not None:
            warnings.append("observations lost in the latest run: dropped_total=%s invalid_total=%s"
                            % (run["last_dropped"].get("dropped_total"),
                               run["last_dropped"].get("invalid_total")))

    return {
        "healthy": healthy,
        "daemon_alive": alive,
        "observations_accessible": obs_exists,
        "schema_readable": schema_readable,
        "last_observation": last_obs,
        "mtime_age_seconds": round(age, 1) if age is not None else None,
        "freshness_threshold_seconds": FRESHNESS_THRESHOLD_SECONDS,
        "fresh": fresh,
        "last_service_record": last_service,
        "run_ended": run_ended,
        "reasons": reasons,
        "warnings": warnings,
    }


def render_health_human(d, color):
    ok = lambda b: _c("yes", _C.GREEN, color) if b else _c("no", _C.RED, color)

    print(_c("FileEviron health", _C.BOLD, color))
    print("  Daemon alive:          %s" % ok(d["daemon_alive"]))
    print("  Observations reachable:%s" % ("  " + ok(d["observations_accessible"])))
    print("  Schema readable:       %s (v%d)" % (ok(d["schema_readable"]), SCHEMA_VERSION))
    if d["mtime_age_seconds"] is not None:
        print("  Freshness (mtime):     age %.1fs / threshold %ds -> %s" %
              (d["mtime_age_seconds"], d["freshness_threshold_seconds"], ok(d["fresh"])))
    else:
        print("  Freshness (mtime):     %s" % _c("n/a (file missing)", _C.YELLOW, color))
    print("  Last record:           %s" % _summary(d["last_observation"]))
    if d["last_service_record"] is not None:
        print("  Last service record:   %s" % _summary(d["last_service_record"]))
    for w in d["warnings"]:
        print("  %s" % _c("warning: %s" % w, _C.YELLOW, color))
    print("")
    if d["healthy"]:
        print(_c("HEALTHY", _C.GREEN, color))
    else:
        print(_c("UNHEALTHY: %s" % "; ".join(d["reasons"]), _C.RED, color))


def cmd_health(args):
    data = gather_health()
    color = (not args.no_color) and sys.stdout.isatty()
    if args.json:
        print(json.dumps(data))
    else:
        render_health_human(data, color)

    if not data["healthy"]:
        if not data["daemon_alive"]:
            sys.stderr.write("Error: FileEviron daemon is not running "
                             "(no root process %s holds %s).\n" % (DAEMON_COMM, LOCK_PATH))
            sys.stderr.write(
                "Hint: start the daemon as root (it takes no arguments), "
                "then re-run '%s health'.\n" % PROG_NAME)
        else:
            sys.stderr.write("Error: observation system unhealthy: %s\n" % "; ".join(data["reasons"]))
            sys.stderr.write("Hint: check %s and the daemon's own log output.\n" % safe(OBSERVATIONS))
        return EXIT_ERROR
    return EXIT_OK


# --- event ----------------------------------------------------------------
def gather_event(event_id, scan_limit_mb, want_all):
    """Default: the record with this event_id in the latest run (from EOF
    back to the last STARTED; event_id is unique within a run). --all:
    every record with this event_id in the scan window, across runs."""
    scan_limit_bytes = scan_limit_mb * 1024 * 1024

    def match_fn(rec):
        # parse_record() already guarantees these are int (never bool) when present.
        return rec.get("schema_version") == SCHEMA_VERSION and rec.get("event_id") == event_id

    if want_all:
        matches, scan_bytes, file_exhausted, scan_limit_reached, skipped, _, _ = reverse_scan(
            OBSERVATIONS, scan_limit_bytes, match_fn, stop_after=MAX_EVENT_MATCHES)
        boundary, older = None, False
    else:
        matches, scan_bytes, file_exhausted, scan_limit_reached, skipped, boundary, older = reverse_scan(
            OBSERVATIONS, scan_limit_bytes, match_fn, stop_fn=_is_started)
        matches = matches[:1]

    lookup = {
        "scan_limit_mb": scan_limit_mb,
        "scan_bytes": scan_bytes,
        "file_exhausted": file_exhausted,
        "scan_limit_reached": scan_limit_reached,
        "skipped_unparseable": skipped,
        "latest_run_started_found": boundary is not None,
        "earlier_runs_in_file": bool(older) if boundary is not None else None,
    }
    return matches, lookup


def render_service_fields(rec):
    """A service record: labelled as such, never shown as an observation."""
    print("  record type:   service record (%s)" % safe(rec["status"]))
    for f in SERVICE_FIELDS:
        if f in rec:
            v = "null" if rec[f] is None else rec[f]
            print("  %-14s %s" % (f + ":", safe(v)))


def render_event_fields(rec):
    """Canonical observation facts only. `event` is an observation viewer."""
    if is_service(rec):
        render_service_fields(rec)
        return
    order = ["event_id", "schema_version", "pid", "proc_start_time", "uid",
              "ppid", "comm", "action", "identity"]
    for f in order:
        if f in rec:
            print("  %-14s %s" % (f + ":", safe(rec[f])))
    if "ts_ns" in rec:
        # RAW kernel timestamp only - deliberately never converted to a
        # calendar date. The ts_ns clock domain is not confirmed to be Unix
        # time (this is why `health` uses file mtime, not ts_ns).
        print("  ts_ns (raw kernel timestamp): %s" % safe(rec["ts_ns"]))
    if rec.get("identity") == "inode":
        if "ino" in rec:
            print("  %-14s %s" % ("ino:", safe(rec["ino"])))
        if "dev" in rec:
            print("  %-14s %s" % ("dev:", safe(rec["dev"])))
    if "bytes" in rec:
        print("  %-14s %s" % ("bytes:", safe(rec["bytes"])))
    if "entropy_sample_score" in rec:
        v = rec["entropy_sample_score"]
        print("  %-14s %s" % ("entropy_sample_score:",
                              "null (sample not read)" if v is None else safe(v)))
    if rec.get("path"):
        print("  %-14s %s" % ("path:", safe(rec["path"])))
    if rec.get("path2"):
        print("  %-14s %s" % ("path2:", safe(rec["path2"])))
    flags = record_flags(rec)
    if flags:
        print("  %-14s %s" % ("flags:", ", ".join(flags)))
    shown = set(order) | {"ts_ns", "ino", "dev", "bytes", "entropy_sample_score",
                          "path", "path2"} | set(FLAG_FIELDS)
    for f in CANONICAL_EVENT_FIELDS:
        if f in rec and f not in shown:
            print("  %-14s %s" % (f + ":", safe(rec[f])))


def cmd_event(args):
    event_id, err = validate_int_range(
        args.event_id, 0, None,
        "Invalid event_id: expected a non-negative integer.",
        "%s event 12345" % PROG_NAME,
    )
    if err:
        for line in err:
            sys.stderr.write(line + "\n")
        return 1

    scan_limit_mb, err = validate_int_range(
        args.scan_limit, 1, MAX_SCAN_LIMIT_MB,
        "Invalid --scan-limit: expected an integer between 1 and %d (MB)." % MAX_SCAN_LIMIT_MB,
        "%s event 12345 --scan-limit 128" % PROG_NAME,
    )
    if err:
        for line in err:
            sys.stderr.write(line + "\n")
        return 1

    matches, lookup = gather_event(event_id, scan_limit_mb, args.all)
    color = (not args.no_color) and sys.stdout.isatty()

    notes = []
    if not args.all:
        if lookup["earlier_runs_in_file"]:
            notes.append("Note: the file holds more than one run; event_id is unique only "
                         "within a run, the lookup covered the latest run only.")
        elif not lookup["latest_run_started_found"] and lookup["file_exhausted"]:
            notes.append("Note: no STARTED record in the file; the lookup covered "
                         "pre-revision records without run boundaries.")
        elif not lookup["latest_run_started_found"]:
            notes.append("Note: the start of the latest run is older than the scanned window "
                         "(last %d MB)." % lookup["scan_limit_mb"])

    if not matches:
        if lookup["file_exhausted"] or lookup["latest_run_started_found"]:
            stderr_lines = ["Event not found: %d" % event_id]
        else:
            stderr_lines = [
                "Event not found in the scanned recent window (last %d MB)."
                % lookup["scan_limit_mb"],
                "The event may be older than the current lookup window.",
            ]
        stderr_lines.extend(notes)
        if lookup["skipped_unparseable"]:
            stderr_lines.append("Note: %d unparseable line(s) were skipped during the scan."
                                % lookup["skipped_unparseable"])
        if args.json:
            print(json.dumps({"lookup": lookup, "found": False}))
        for line in stderr_lines:
            sys.stderr.write(line + "\n")
        return 1

    if args.all:
        if args.json:
            print(json.dumps({"lookup": lookup, "matches": matches}))
        else:
            print(_c("FileEviron event - %d match(es)" % len(matches), _C.BOLD, color))
            print("  Unparseable lines skipped: %d" % lookup["skipped_unparseable"])
            for i, rec in enumerate(matches):
                print("")
                print(_c("  [%d]" % (i + 1), _C.YELLOW, color))
                render_event_fields(rec)
        if len(matches) >= MAX_EVENT_MATCHES:
            sys.stderr.write("Note: stopped after %d matches.\n" % MAX_EVENT_MATCHES)
        return 0

    rec = matches[0]
    for line in notes:
        sys.stderr.write(line + "\n")
    if args.json:
        out = {"lookup": lookup, "record_type": "service" if is_service(rec) else "observation"}
        out.update(rec)
        print(json.dumps(out))
    else:
        title = "FileEviron event (service record)" if is_service(rec) else "FileEviron event"
        print(_c(title, _C.BOLD, color))
        print("  Unparseable lines skipped: %d" % lookup["skipped_unparseable"])
        render_event_fields(rec)
    return 0


# --- process --------------------------------------------------------------
def gather_process(pid, scan_limit_mb, limit):
    """Observations (never service records) of `pid`, newest first, grouped
    into process instances by (pid, proc_start_time): the same pid with a
    different proc_start_time is a different process."""
    scan_limit_bytes = scan_limit_mb * 1024 * 1024

    def match_fn(rec):
        # parse_record() guarantees an int pid (never bool: "pid": true does
        # not match pid 1); service records carry no pid and are excluded.
        if is_service(rec):
            return False
        v = rec.get("pid")
        return type(v) is int and v == pid

    matches, scan_bytes, file_exhausted, scan_limit_reached, skipped, _, _ = reverse_scan(
        OBSERVATIONS, scan_limit_bytes, match_fn, stop_after=limit)

    groups = []
    by_start = {}
    for rec in matches:
        key = rec.get("proc_start_time")
        if key not in by_start:
            by_start[key] = {"proc_start_time": key, "comm": rec.get("comm"),
                             "matches_returned": 0, "observations": []}
            groups.append(by_start[key])
        g = by_start[key]
        g["matches_returned"] += 1
        g["observations"].append(rec)

    lookup = {
        "scan_limit_mb": scan_limit_mb,
        "scan_bytes": scan_bytes,
        "file_exhausted": file_exhausted,
        "scan_limit_reached": scan_limit_reached,
        "skipped_unparseable": skipped,
    }
    return matches, groups, lookup


def cmd_process(args):
    pid, err = validate_int_range(
        args.pid, 1, 4194304,
        "Invalid pid: expected an integer between 1 and 4194304.",
        "%s process 23036" % PROG_NAME,
    )
    if err:
        for line in err:
            sys.stderr.write(line + "\n")
        return 1

    limit, err = validate_int_range(
        args.limit, 1, MAX_PROCESS_LIMIT,
        "Invalid --limit: expected an integer between 1 and %d." % MAX_PROCESS_LIMIT,
        "%s process 23036 --limit 10" % PROG_NAME,
    )
    if err:
        for line in err:
            sys.stderr.write(line + "\n")
        return 1

    scan_limit_mb, err = validate_int_range(
        args.scan_limit, 1, MAX_SCAN_LIMIT_MB,
        "Invalid --scan-limit: expected an integer between 1 and %d (MB)." % MAX_SCAN_LIMIT_MB,
        "%s process 23036 --scan-limit 128" % PROG_NAME,
    )
    if err:
        for line in err:
            sys.stderr.write(line + "\n")
        return 1

    matches, groups, lookup = gather_process(pid, scan_limit_mb, limit)
    color = (not args.no_color) and sys.stdout.isatty()

    if not matches:
        if lookup["file_exhausted"]:
            msg = "No observations for pid %d in the scanned file." % pid
        else:
            msg = ("No observations for pid %d in the scanned recent window (last %d MB); "
                   "it may be older." % (pid, lookup["scan_limit_mb"]))
        if args.json:
            print(json.dumps({
                "pid": pid, "matches_returned": 0, "limit": limit,
                "lookup": lookup, "process_instances": 0, "processes": [],
            }))
        sys.stderr.write(msg + "\n")
        if lookup["skipped_unparseable"]:
            sys.stderr.write("Note: %d unparseable line(s) were skipped during the scan.\n"
                             % lookup["skipped_unparseable"])
        return 1

    if lookup["file_exhausted"]:
        found_msg = "%d matching observations found in the scanned file." % len(matches)
    else:
        found_msg = ("%d matching observations found in the scanned recent window (last %d MB)."
                     % (len(matches), lookup["scan_limit_mb"]))

    if args.json:
        print(json.dumps({
            "pid": pid, "matches_returned": len(matches), "limit": limit,
            "lookup": lookup, "process_instances": len(groups), "processes": groups,
        }))
        return 0

    print(_c("FileEviron process", _C.BOLD, color))
    print("  pid:              %s" % pid)
    print("  matches_returned: %d" % len(matches))
    print("  process instances (pid, proc_start_time): %d" % len(groups))
    print("  %s" % found_msg)
    print("  Unparseable lines skipped: %d" % lookup["skipped_unparseable"])

    for gi, g in enumerate(groups):
        print("")
        print(_c("  Process instance %d of %d" % (gi + 1, len(groups)), _C.BOLD, color))
        print("    proc_start_time:  %s" % safe("unknown" if g["proc_start_time"] is None
                                                else g["proc_start_time"]))
        print("    comm:             %s" % safe(g["comm"]))
        print("    matches_returned: %d" % g["matches_returned"])
        dist = {}
        for rec in g["observations"]:
            a = rec.get("action")
            dist[a] = dist.get(a, 0) + 1
        print("    Action distribution (of returned matches):")
        for a in sorted(dist, key=lambda k: -dist[k]):
            print("      %-10s %d" % (safe(a), dist[a]))
        print("")
        print("    Observations (newest first):")
        for i, rec in enumerate(g["observations"]):
            print("")
            print("    [%d]" % (i + 1))
            render_event_fields(rec)

    return 0

# --- argparse / help-as-tutorial ---------------------------------------------
class FCArgumentParser(argparse.ArgumentParser):
    """Overrides argparse's default error() (which prints raw usage and
    exits 2) so unknown commands / bad flags get a clear, consistent
    'Error: ... / Hint: ...' message on stderr and exit 1, per the CLI's
    own exit-code contract (0 success, 1 any error)."""
    def error(self, message):
        sys.stderr.write("Error: %s\n" % message)
        sys.stderr.write("Hint: run '%s --help' for usage.\n" % self.prog)
        sys.exit(1)


def _top_level_epilog():
    return (
        "Examples:\n"
        "  %(p)s status                 Show daemon/dataset summary\n"
        "  %(p)s status --json          Same, as machine-readable JSON\n"
        "  %(p)s health                 Check whether the observation system is operational\n"
        "  %(p)s health --json          Same, as machine-readable JSON\n"
        "  %(p)s event 12345            Look up one observation by event_id\n"
        "  %(p)s process 23036          List recent observations for a pid\n"
        "\n"
        "Exit codes: 0 = success, 1 = error, 77 = the observations file is not readable\n"
        "by this user (see each command's own help for details).\n"
        "\n"
        "The observations file is %(f)s (root only);\n"
        "use --file PATH to read a copy.\n"
    ) % {"p": PROG_NAME, "f": OBSERVATIONS_DEFAULT}


def build_parser():
    parser = FCArgumentParser(
        prog=PROG_NAME,
        description="FileEviron - read-only CLI for the FileEviron Observation canonical observation stream.",
        epilog=_top_level_epilog(),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--version", action="version",
        # Static and unconditional: brand name + schema version only.
        # Deliberately NOT the rename-safe PROG_NAME, and NEVER anything
        # dynamic (no kernel/time/daemon state).
        version="FileEviron 0.1.0-preview\nSchema v1",
    )
    parser.add_argument(
        "--file", dest="file", metavar="PATH", default=None,
        help="Read this observations file (for example a copy) instead of %s."
             % OBSERVATIONS_DEFAULT,
    )

    sub = parser.add_subparsers(dest="command", metavar="<command>")

    status_p = sub.add_parser(
        "status",
        help="Show daemon/dataset summary.",
        description=(
            "Report whether the FileEviron daemon is running, metadata about "
            "the observation stream (existence, size, line count, and the "
            "last record), and the service records of the latest run (STARTED, "
            "the newest DROPPED, LIMIT_REACHED, STOPPED). The line count is "
            "obtained by reading the whole file, so the command takes longer "
            "as the file grows. Always succeeds (exit 0) if it can "
            "produce a report, even if the daemon turns out to be down - that is "
            "informational, not an error, for this command."
        ),
        epilog="Examples:\n  %s status\n  %s status --json\n" % (PROG_NAME, PROG_NAME),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    status_p.add_argument("--json", action="store_true",
                           help="Emit machine-readable JSON to stdout, no color/decoration (default: false).")
    status_p.add_argument("--no-color", action="store_true",
                           help="Disable ANSI colors even on a TTY (default: false).")

    health_p = sub.add_parser(
        "health",
        help="Report whether the observation system is operational; exit code reflects health.",
        description=(
            "Check daemon liveness, observations.jsonl accessibility, schema readability, "
            "freshness via file mtime (never ts_ns), and the newest service record of the "
            "latest run: LIMIT_REACHED or STOPPED means the run has ended (unhealthy); "
            "DROPPED is reported as a warning. Exits 0 when healthy, 1 when not, "
            "so it can gate scripts/CI directly."
        ),
        epilog="Examples:\n  %s health\n  %s health --json\n" % (PROG_NAME, PROG_NAME),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    health_p.add_argument("--json", action="store_true",
                           help="Emit machine-readable JSON to stdout, no color/decoration (default: false).")
    health_p.add_argument("--no-color", action="store_true",
                           help="Disable ANSI colors even on a TTY (default: false).")

    event_p = sub.add_parser(
        "event",
        help="Look up a single record by event_id in the latest run (reverse scan from newest).",
        description=(
            "Look up one record by its event_id in the latest daemon run: "
            "observations.jsonl is scanned backward from the end (newest first) "
            "to the run's STARTED record, up to --scan-limit MB. event_id is "
            "unique only within a run; event 0 is the run's STARTED record. A "
            "service record (STARTED, DROPPED, LIMIT_REACHED, STOPPED) is shown "
            "and labelled as such, never as an observation. event_id is "
            "assigned in userspace in write order, not a kernel sequence number "
            "(see OBSERVATION_SCHEMA_v1.md); ts_ns is shown as the raw kernel "
            "timestamp, never converted to a calendar date."
        ),
        epilog=(
            "Examples:\n"
            "  {p} event 12345                 Show event_id 12345 of the latest run\n"
            "  {p} event 0                     Show the latest run's STARTED record\n"
            "  {p} event 12345 --json          Same, as machine-readable JSON\n"
            "  {p} event 12345 --all           Show every match within the scan window, across runs\n"
            "  {p} event 12345 --scan-limit 256  Widen the backward scan to 256MB\n"
        ).format(p=PROG_NAME),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    event_p.add_argument("event_id", help="The event_id to look up (non-negative integer; 0 is STARTED).")
    event_p.add_argument("--json", action="store_true",
                          help="Emit machine-readable JSON to stdout, no color/decoration (default: false).")
    event_p.add_argument("--all", action="store_true",
                          help="Show every matching record found within the scan window, "
                               "across runs (at most %d), not just the one in the latest run "
                               "(default: false)."
                               % MAX_EVENT_MATCHES)
    event_p.add_argument("--scan-limit", dest="scan_limit", default=str(DEFAULT_SCAN_LIMIT_MB),
                          help="Maximum MB to scan backward from EOF, 1..%d; a maximum, not a required "
                               "read (default: %d)." % (MAX_SCAN_LIMIT_MB, DEFAULT_SCAN_LIMIT_MB))
    event_p.add_argument("--no-color", action="store_true",
                          help="Disable ANSI colors even on a TTY (default: false).")

    process_p = sub.add_parser(
        "process",
        help="List recent observations for a given pid (reverse scan from newest).",
        description=(
            "List up to --limit most-recent canonical observation records for a "
            "given pid, scanning observations.jsonl backward from the end "
            "(newest first) up to --scan-limit MB, grouped by process instance "
            "(pid, proc_start_time): the same pid with a different "
            "proc_start_time is a different process. Service records are never "
            "listed. This is an OBSERVATION viewer only."
        ),
        epilog=(
            "Examples:\n"
            "  {p} process 23036                 Show up to 20 most-recent observations for pid 23036\n"
            "  {p} process 23036 --json          Same, as machine-readable JSON\n"
            "  {p} process 23036 --limit 5       Cap the result count instead of the default 20\n"
            "  {p} process 23036 --scan-limit 256  Widen the backward scan to 256MB\n"
        ).format(p=PROG_NAME),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    process_p.add_argument("pid", help="The pid to look up (integer, 1..4194304).")
    process_p.add_argument("--json", action="store_true",
                            help="Emit machine-readable JSON to stdout, no color/decoration (default: false).")
    process_p.add_argument("--limit", default="20",
                            help="Maximum number of most-recent matches to return, 1..%d "
                                 "(default: 20). Independent of --scan-limit." % MAX_PROCESS_LIMIT)
    process_p.add_argument("--scan-limit", dest="scan_limit", default=str(DEFAULT_SCAN_LIMIT_MB),
                            help="Maximum MB to scan backward from EOF, 1..%d; a maximum, not a required "
                                 "read (default: %d)." % (MAX_SCAN_LIMIT_MB, DEFAULT_SCAN_LIMIT_MB))
    process_p.add_argument("--no-color", action="store_true",
                            help="Disable ANSI colors even on a TTY (default: false).")

    return parser


def main(argv=None):
    global OBSERVATIONS
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.file is not None:
        OBSERVATIONS = args.file

    if args.command is None:
        sys.stderr.write("Error: no command given.\n")
        sys.stderr.write("Hint: run '%s --help' for usage.\n" % PROG_NAME)
        return 1

    try:
        if args.command == "status":
            return cmd_status(args)
        if args.command == "health":
            return cmd_health(args)
        if args.command == "event":
            return cmd_event(args)
        if args.command == "process":
            return cmd_process(args)
        # Unreachable: argparse subparsers already restrict the choice set.
        sys.stderr.write("Error: unknown command '%s'.\n" % args.command)
        sys.stderr.write("Hint: run '%s --help' for usage.\n" % PROG_NAME)
        return 1
    except AccessError:
        sys.stderr.write("Error: permission denied reading %s: the file is readable only by root.\n"
                         % safe(OBSERVATIONS))
        sys.stderr.write("Hint: run as root, or use --file PATH to read a copy.\n")
        return EXIT_ACCESS
    except ReadError as e:
        sys.stderr.write("Error: cannot read observations file %s\n" % safe(str(e)))
        return EXIT_ERROR
    except Exception as e:  # never crash - always report cleanly
        sys.stderr.write("Error: unexpected failure: %s\n" % safe(str(e)))
        sys.stderr.write("Hint: this is likely a bug in %s - please report it.\n" % PROG_NAME)
        return 1


if __name__ == "__main__":
    sys.exit(main())
