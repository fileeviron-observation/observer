#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Vladimir Lazov
# SPDX-License-Identifier: Apache-2.0
"""Smoke test for FileEviron Observation.

Run as root from the root of the repository, after make:

    sudo tests/smoke_test.py [DAEMON]

DAEMON is the daemon binary to test; the default is ./fileeviron.

The test starts the daemon, waits for its STARTED record, creates a new file
in a new temporary directory and writes 4096 bytes to it, stops the daemon
with SIGTERM, and checks the records of this run in the output file of the
daemon.

It refuses to run (NOT_RUN), without starting the daemon, when it is not run
as root, when the daemon binary is missing, when a daemon is already running
or this cannot be checked, or when the existing output file is not a regular
file or does not end with a newline. A file without a final newline ends
with an incomplete line, and the STARTED record of a new run would continue
that line, so the new run could not be checked as separate lines.

The test appends one run to the output file and never deletes, truncates or
rewrites it. It removes its temporary directory.

The last line of output is the result; the exit code matches it:

    SMOKE_TEST=PASS          0
    SMOKE_TEST=FAIL          1
    SMOKE_TEST=INCONCLUSIVE  2  (the daemon reported dropped observations)
    SMOKE_TEST=NOT_RUN       3
"""
import fcntl
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

OUTPUT_PATH = "/var/lib/fileeviron-observation/observations.jsonl"
LOCK_PATH = "/run/fileeviron-observation.lock"
DEFAULT_DAEMON = "./fileeviron"
MARKER_BYTES = 4096
START_TIMEOUT_SEC = 30.0
STOP_TIMEOUT_SEC = 30.0
POLL_INTERVAL_SEC = 0.05
SETTLE_SEC = 0.5

PASS = "PASS"
FAIL = "FAIL"
INCONCLUSIVE = "INCONCLUSIVE"
NOT_RUN = "NOT_RUN"
EXIT_CODES = {PASS: 0, FAIL: 1, INCONCLUSIVE: 2, NOT_RUN: 3}

DAEMON_EXIT_DROPPED = 3


def is_int(value):
    """True for a JSON integer (bool is not an integer here)."""
    return isinstance(value, int) and not isinstance(value, bool)


def daemon_running(lock_path=LOCK_PATH):
    """True if a process holds the instance lock of the daemon, False if
    not. The daemon takes the lock with flock(); the lock file is opened
    read-only and never created here. Raises OSError if this cannot be
    checked."""
    try:
        fd = os.open(lock_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return False
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        fcntl.flock(fd, fcntl.LOCK_UN)
        return False
    finally:
        os.close(fd)


def check_boundary(path=OUTPUT_PATH):
    """Return (ok, offset, reason). ok is True when a new run can be
    appended and read back as separate lines: the file is absent, empty, or
    a regular file whose last byte is a newline. offset is the size of the
    file, where the new run will begin."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return True, 0, ""
    if not stat.S_ISREG(st.st_mode):
        return False, 0, "%s is not a regular file" % path
    if st.st_size == 0:
        return True, 0, ""
    with open(path, "rb") as f:
        f.seek(st.st_size - 1)
        last = f.read(1)
    if last != b"\n":
        return False, 0, ("%s does not end with a newline: its last line is "
                          "incomplete, and a new run would continue it; move "
                          "the file away first" % path)
    return True, st.st_size, ""


def parse_run(data):
    """Split the bytes of one run into records. Return (records, problems);
    a line that is not a JSON object is kept as None."""
    problems = []
    if not data:
        return [], ["no lines were written after the saved position"]
    if not data.endswith(b"\n"):
        problems.append("the last line of the run is incomplete")
    lines = data.split(b"\n")
    if lines[-1] == b"":
        lines = lines[:-1]
    records = []
    for number, raw in enumerate(lines, 1):
        try:
            rec = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as e:
            problems.append("line %d of the run is not valid JSON (%s)" % (number, e))
            records.append(None)
            continue
        if not isinstance(rec, dict):
            problems.append("line %d of the run is not a JSON object" % number)
            records.append(None)
            continue
        records.append(rec)
    return records, problems


def evaluate(data, marker_path, marker_ino, marker_dev, nbytes, pid, returncode):
    """Check the records of one run. Return (result, problems, notes).

    data        the bytes the run appended to the output file
    marker_path the absolute path the test passed to openat
    marker_ino  st_ino of the marker file
    marker_dev  st_dev of the marker file in the kernel's encoding,
                (major << 20) | minor
    nbytes      the length of the single write to the marker file
    pid         the process ID of the test
    returncode  the exit code of the daemon (None if it was killed)
    """
    records, problems = parse_run(data)
    notes = []

    for number, rec in enumerate(records, 1):
        if rec is None:
            continue
        version = rec.get("schema_version")
        if not (is_int(version) and version == 1):
            problems.append("line %d: schema_version is %r, not 1" % (number, version))

    if records:
        first, last = records[0], records[-1]
        if not (first is not None and first.get("status") == "STARTED"
                and is_int(first.get("event_id")) and first.get("event_id") == 0):
            problems.append("the run does not begin with STARTED, event_id 0")
        if not (last is not None and last.get("status") == "STOPPED"):
            problems.append("the run does not end with STOPPED")
        for number, rec in enumerate(records, 1):
            if rec is None:
                continue
            event_id = rec.get("event_id")
            if not (is_int(event_id) and event_id == number - 1):
                problems.append("line %d: event_id is %r, expected %d"
                                % (number, event_id, number - 1))
                break
        stopped_code = last.get("exit_code") if last is not None else None
        if returncode is None:
            problems.append("the daemon was killed, it has no exit code")
        elif not (is_int(stopped_code) and stopped_code == returncode):
            problems.append("STOPPED reports exit_code %r, the daemon exited with %r"
                            % (stopped_code, returncode))

    good = [r for r in records if r is not None]
    creates = [r for r in good if r.get("action") == "CREATE"
               and r.get("pid") == pid and r.get("path") == marker_path]
    writes = [r for r in good if r.get("action") == "WRITE"
              and r.get("pid") == pid and r.get("identity") == "inode"
              and r.get("ino") == marker_ino]
    marker_problems = []
    if not creates:
        marker_problems.append("no CREATE of %s by pid %d" % (marker_path, pid))
    if len(writes) != 1:
        marker_problems.append("%d WRITE records for the marker file (inode %d) by pid %d, "
                               "expected exactly 1" % (len(writes), marker_ino, pid))
    else:
        if writes[0].get("bytes") != nbytes:
            marker_problems.append("the WRITE to the marker file has bytes %r, expected %d"
                                   % (writes[0].get("bytes"), nbytes))
        if writes[0].get("dev") != marker_dev:
            notes.append("the WRITE to the marker file has dev %r, the converted st_dev is %d; "
                         "the schema allows a difference on some file systems"
                         % (writes[0].get("dev"), marker_dev))

    if problems:
        return FAIL, problems + marker_problems, notes
    if returncode == DAEMON_EXIT_DROPPED:
        return INCONCLUSIVE, [], notes + marker_problems + [
            "the daemon exited with code 3: observations were dropped, so a missing "
            "record proves nothing"]
    if returncode != 0:
        return FAIL, ["the daemon exited with code %r, expected 0" % returncode] + marker_problems, notes
    if marker_problems:
        return FAIL, marker_problems, notes
    return PASS, [], notes


def wait_for_started(proc, offset, path=OUTPUT_PATH, timeout=START_TIMEOUT_SEC):
    """Wait until the first line after offset is a complete STARTED record.
    The file size is polled with stat(); the file is read only once a new
    line can be there. Return (True, "") or (False, reason)."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        code = proc.poll()
        if code is not None:
            return False, "the daemon exited with code %d before writing STARTED" % code
        try:
            size = os.stat(path).st_size
        except FileNotFoundError:
            size = 0
        if size > offset:
            with open(path, "rb") as f:
                f.seek(offset)
                chunk = f.read(4096)
            end = chunk.find(b"\n")
            if end >= 0:
                try:
                    rec = json.loads(chunk[:end].decode("utf-8"))
                except (UnicodeDecodeError, ValueError):
                    rec = None
                if (isinstance(rec, dict) and rec.get("status") == "STARTED"
                        and rec.get("event_id") == 0):
                    return True, ""
                return False, "the first line of the run is not a STARTED record"
        time.sleep(POLL_INTERVAL_SEC)
    return False, "no STARTED record within %d seconds" % timeout


def stop_daemon(proc, timeout=STOP_TIMEOUT_SEC):
    """Send SIGTERM and wait. Return the exit code, or None if the daemon
    had to be killed."""
    proc.send_signal(signal.SIGTERM)
    try:
        return proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        return None


def tail(path, lines=20):
    try:
        with open(path, "rb") as f:
            text = f.read().decode("utf-8", "replace")
    except OSError:
        return []
    return text.splitlines()[-lines:]


def finish(result, lines):
    for line in lines:
        print(line)
    print("SMOKE_TEST=%s" % result)
    sys.stdout.flush()
    return EXIT_CODES[result]


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if args and args[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    if len(args) > 1:
        return finish(NOT_RUN, ["usage: smoke_test.py [DAEMON]"])
    daemon = os.path.abspath(args[0] if args else DEFAULT_DAEMON)

    if os.geteuid() != 0:
        return finish(NOT_RUN, ["the test must be run as root"])
    if not (os.path.isfile(daemon) and os.access(daemon, os.X_OK)):
        return finish(NOT_RUN, ["daemon binary %s is missing or not executable; "
                                "run make first" % daemon])
    try:
        running = daemon_running()
    except OSError as e:
        return finish(NOT_RUN, ["cannot check whether a daemon is running: %s" % e])
    if running:
        return finish(NOT_RUN, ["a FileEviron Observation daemon is already running "
                                "(%s is locked)" % LOCK_PATH])
    ok, offset, reason = check_boundary()
    if not ok:
        return finish(NOT_RUN, [reason])

    tmpdir = tempfile.mkdtemp(prefix="fileeviron-smoke-")
    marker = os.path.join(tmpdir, "marker-%s" % os.urandom(8).hex())
    out_log = os.path.join(tmpdir, "daemon.stdout")
    err_log = os.path.join(tmpdir, "daemon.stderr")
    pid = os.getpid()
    info = ["daemon: %s" % daemon, "output file: %s (run begins at byte %d)" % (OUTPUT_PATH, offset)]
    proc = None
    try:
        # Nothing is printed while the daemon runs: the test's own writes to
        # stdout would be recorded too.
        sys.stdout.flush()
        with open(out_log, "wb") as out, open(err_log, "wb") as err:
            proc = subprocess.Popen([daemon], stdin=subprocess.DEVNULL,
                                    stdout=out, stderr=err, close_fds=True)
        started, reason = wait_for_started(proc, offset)
        if not started:
            returncode = stop_daemon(proc) if proc.poll() is None else proc.returncode
            lines = info + [reason, "daemon exit code: %r" % returncode, "daemon stderr (last lines):"]
            return finish(FAIL, lines + ["  " + l for l in tail(err_log)])

        # openat() is called explicitly (dir_fd), whatever the C library does
        # for open(); the absolute path is what the CREATE record must show.
        try:
            dir_fd = os.open(tmpdir, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC,
                             0o600, dir_fd=dir_fd)
            finally:
                os.close(dir_fd)
            try:
                st = os.fstat(fd)
                data = bytes((i * 7 + 3) % 256 for i in range(MARKER_BYTES))
                written = os.write(fd, data)
            finally:
                os.close(fd)
        except OSError as e:
            returncode = stop_daemon(proc)
            return finish(FAIL, info + ["cannot create or write the marker file: %s" % e,
                                        "daemon exit code: %r" % returncode])
        marker_ino = st.st_ino
        marker_dev = (os.major(st.st_dev) << 20) | os.minor(st.st_dev)
        time.sleep(SETTLE_SEC)

        returncode = stop_daemon(proc)
        with open(OUTPUT_PATH, "rb") as f:
            f.seek(offset)
            run = f.read()

        info += ["marker: %s inode %d dev %d, %d bytes written by pid %d"
                 % (marker, marker_ino, marker_dev, written, pid),
                 "daemon exit code: %r" % returncode]
        if written != MARKER_BYTES:
            return finish(FAIL, info + ["short write to the marker file: %d of %d bytes"
                                        % (written, MARKER_BYTES)])
        result, problems, notes = evaluate(run, marker, marker_ino, marker_dev,
                                           MARKER_BYTES, pid, returncode)
        lines = info + ["problem: " + p for p in problems] + ["note: " + n for n in notes]
        if result == FAIL:
            lines += ["daemon stderr (last lines):"] + ["  " + l for l in tail(err_log)]
        return finish(result, lines)
    finally:
        if proc is not None and proc.poll() is None:
            stop_daemon(proc)
        shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
