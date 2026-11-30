<!--
SPDX-FileCopyrightText: 2026 Vladimir Lazov
SPDX-License-Identifier: Apache-2.0
-->

# FileEviron Observation

FileEviron Observation is a Linux daemon that uses eBPF to record file
activity on a host: files that are created, read, written, renamed and
deleted, and writable shared file mappings that are created, synced and
unmapped. Every record is one line of JSON, tied to the process that acted
and, where the kernel exposes it, to the inode and device of the file. The
daemon records what happened. It does not evaluate the activity and does
not block anything.

This repository contains only the observation component. Threat detection
and enforcement are not part of it.

Version: 0.1.0-preview.

## Status: preview

This preview release has been tested on one configuration only.
It is not a complete audit of file activity. See "Limitations" for coverage gaps
and "Measured overhead" for the event losses observed under load.

The output format, described in
[docs/OBSERVATION_SCHEMA_v1.md](docs/OBSERVATION_SCHEMA_v1.md), is a preview
as well: until the first stable release, the fields, values and records of
schema version 1 may still change, including their meaning, and every change
is listed in the change log of the schema.

## Licenses

| Component | Files | License |
|---|---|---|
| Daemon (userspace) | fileeviron.c | Apache-2.0 |
| eBPF programs | fileeviron.bpf.c | GPL-2.0-only OR BSD-2-Clause |
| Command-line tool | tools/fileeviron, tools/fileeviron_cli.py | Apache-2.0 |
| Smoke test | tests/smoke_test.py | Apache-2.0 |
| Build files | Makefile, .gitignore | Apache-2.0 |
| Documentation | README.md, SECURITY.md, CONTRIBUTING.md, LICENSING.md, docs/OBSERVATION_SCHEMA_v1.md | Apache-2.0 |

Each of these files states its license in its own header. See
[LICENSING.md](LICENSING.md) for the details and the [LICENSES](LICENSES/)
directory for the license texts.

## What is recorded

The daemon attaches eBPF programs to system call tracepoints and writes one
observation for each call that passes its filters:

| Action | System calls | File identified by, when available |
|---|---|---|
| CREATE | openat with O_CREAT | path argument |
| READ | read | inode and device |
| WRITE | write, pwrite64, writev | inode and device |
| RENAME | rename, renameat2 | source and target path arguments |
| UNLINK | unlink, unlinkat | path argument |
| MMAP | mmap of a file, shared and writable, when the call succeeds | inode and device |
| MSYNC | msync of a mapping recorded by MMAP | inode and device |
| MUNMAP | munmap of a mapping recorded by MMAP, when the call succeeds | inode and device |

Every observation also carries the process ID, the start time of the
process, the real user ID, the parent process ID and the process name, and a
byte count whose meaning depends on the action. For WRITE it carries a
score computed from the number of distinct byte values among the first 64
bytes of the buffer; it is not Shannon entropy and implies no judgement.
Service records mark the start (STARTED) and the end (STOPPED) of each run,
losses counted by the daemon (DROPPED) and output limits (LIMIT_REACHED).

Most actions are recorded when the system call is entered, before the
kernel acts: they are attempts, and the call may still fail. CREATE records
the intent to create; it also appears when an existing file is opened with
O_CREAT. MMAP and MUNMAP are recorded only after the call has succeeded.

The schema in [docs/OBSERVATION_SCHEMA_v1.md](docs/OBSERVATION_SCHEMA_v1.md)
is the reference for every field, value and record. An example observation,
with illustrative values:

    {"schema_version":1,"event_id":42,"ts_ns":1234567890123,"pid":4242,"proc_start_time":1234000000000,"uid":1000,"ppid":4200,"comm":"python3","action":"WRITE","identity":"inode","ino":131074,"dev":8388609,"bytes":4096,"entropy_sample_score":200,"path":"","path2":""}

## Requirements

- Linux on x86_64. The build is set up for x86_64 only.
- Root privileges, on the host itself: the daemon must run in the initial
  PID namespace and in the mount namespace of PID 1, so it cannot run
  inside a container that has its own PID or mount namespace.
- A kernel with BTF type information (/sys/kernel/btf/vmlinux, built with
  CONFIG_DEBUG_INFO_BTF=y). The eBPF ring buffer needs Linux 5.8 or later.
  Kernels other than the tested one have not been tried.
- For building: make, clang with the BPF target, gcc 12 or later, bpftool,
  and the development files of libbpf, libelf and zlib.
- For the command-line tool and the smoke test: Python 3.

Tested on Ubuntu 24.04 with kernel 6.8.0-149-generic on x86_64, with gcc
13.3.0, clang 18.1.3, bpftool 7.4.0, libbpf 1.3.0 and Python 3.12.3.

## Building

    make

The build creates vmlinux.h from the BTF information of the running kernel
(/sys/kernel/btf/vmlinux) with bpftool, compiles the eBPF programs with
clang, embeds the compiled object in the daemon through a skeleton that
bpftool makes from it, and builds the daemon, fileeviron, with gcc.
vmlinux.h is created by the build and is not part of the repository.

    make check       # reports whether root, clang, bpftool and BTF are available
    make WERROR=1    # treats userspace compiler warnings as errors
    make clean       # removes everything the build created, including vmlinux.h

## Running

    sudo ./fileeviron

The daemon takes no arguments other than -h (help). It runs in the
foreground until it receives SIGINT (Ctrl+C) or SIGTERM. It is started by
hand: no service unit or package is provided, and it does not start at
boot.

- Output: /var/lib/fileeviron-observation/observations.jsonl. The daemon
  creates the directory (owned by root, mode 0700) and the file (owned by
  root, mode 0600) when they are missing. It refuses to start if the
  directory, the file or the directories leading to them are not owned and
  protected as expected.
- The file is only appended to: a run never deletes, rewrites or truncates
  earlier lines. There is no rotation; to start a new file, stop the daemon
  and move the file away.
- Only one instance runs at a time: it holds a lock on
  /run/fileeviron-observation.lock.
- Output limits: the run stops with a LIMIT_REACHED record and exit code 5
  when the file reaches 4 GiB (less a small reserve for the closing
  records), or when free space on its file system drops below 512 MiB.
  While the file is at the size limit, every start is refused until the
  file is moved away.
- Exit codes: 0 done; 1 refused to start or failed; 3 done, but the kernel
  dropped observations; 4 writing the output file failed; 5 an output limit
  was reached.

## Command-line tool

tools/fileeviron reads the output file. It never writes to it and never
signals the daemon.

    sudo tools/fileeviron status             # daemon state, file size, line count, latest run
    sudo tools/fileeviron health             # exit code 0 when healthy, 1 when not
    sudo tools/fileeviron event <event_id>   # one record of the latest run
    sudo tools/fileeviron process <pid>      # recent observations of one process
    tools/fileeviron --help

The output file is readable only by root; --file PATH reads a copy instead.
status counts lines by reading the whole file, so it takes longer as the
file grows, and the file can reach 4 GiB. event and process scan the file
backwards from its end, up to 64 MB by default (--scan-limit). The exit
codes of the tool are 0 (success), 1 (error) and 77 (the file is not
readable by this user); health exits with 1 when the system is not healthy.

## Smoke test

After building, run as root from the root of the repository:

    sudo tests/smoke_test.py

An optional argument names another daemon binary; the default is
./fileeviron. The test:

1. Refuses to run, without starting the daemon, if it is not run as root,
   if the daemon binary is missing, if a daemon is already running or this
   cannot be checked, or if the existing output file is not a regular file
   or does not end with a newline. A file without a final newline ends with
   an incomplete line, and the first record of a new run would continue it;
   move such a file away first.
2. Starts the daemon, waits for its STARTED record, creates a new file in a
   new temporary directory and writes 4096 bytes to it.
3. Stops the daemon with SIGTERM. If the daemon has not stopped after 30
   seconds, it is killed and the test fails.
4. Checks the records of this run: every line is JSON with schema version
   1; the run begins with STARTED (event_id 0) and ends with STOPPED;
   event_id grows by one per line; STOPPED reports the exit code of the
   daemon; and the CREATE of the new file and exactly one WRITE to it were
   recorded with the process ID of the test. WRITE carries no path, so it
   is matched by the inode of the file.

The last line of output is the result: SMOKE_TEST=PASS (exit code 0), FAIL
(1), INCONCLUSIVE (2: the daemon reported dropped observations, so a missing
record proves nothing) or NOT_RUN (3).

The test appends one run to
/var/lib/fileeviron-observation/observations.jsonl and never deletes,
truncates or rewrites that file. It removes its temporary directory when it
is done.

## Limitations

What is not recorded:

- System calls outside the hooked set, among them open, creat and openat2
  (programs that call open directly, as many musl-based programs do,
  produce no CREATE), renameat, pread64, readv, pwritev, pwritev2,
  sendfile, splice, copy_file_range, ftruncate, link, mprotect and mremap,
  files created with O_TMPFILE, and asynchronous I/O.
- io_uring operations: they do not pass through the system call
  tracepoints.
- 32-bit and x32 system calls on x86_64, including int $0x80 issued by a
  64-bit process. The schema describes the specific writes tested on this
  VM and identifies the other cases covered by kernel source analysis.
- Reads and writes of fewer than 64 bytes; reads on descriptors 0 to 2 and
  reads whose descriptor does not resolve to an inode; for writev,
  everything after the first buffer.
- Writes made through a shared mapping. Only the mapping itself (MMAP) and
  msync and munmap of it are recorded, and only when they use the exact
  start address of the mapping; mremap and mprotect are not followed.
- The activity of the daemon itself.

See "Coverage filters" and "Coverage and limitations" in the schema. The
absence of a record is not proof that nothing happened.

Losses and limits:

- All processes share one ring buffer of 1 MiB. Any local user, including
  an unprivileged one, can make hooked system calls, even calls that fail,
  faster than the daemon writes their records, and observations are then
  dropped. The run reports drops with DROPPED records, with dropped_total
  in STOPPED and with exit code 3. The loss counters do not cover every
  case (see "What the loss counters count" in the schema), so a run
  without DROPPED does not prove that nothing was missed.
- The health command of the command-line tool reports DROPPED as a
  warning, not as unhealthy; DROPPED records and exit code 3 show whether
  observations were lost.
- Under sustained load the periodic loss report and the free-space check
  can be postponed until the load pauses, and the daemon can be slow to
  stop after SIGTERM.
- When a run stops on a fatal condition (exit code 1, 4 or 5), records
  still in the ring buffer are neither written nor counted.
- If /var/lib is on a file system that unprivileged users can write to,
  any such user can bring its free space below 512 MiB and so stop the
  daemon. Once the file has reached the size limit, every start is refused
  until the file is moved away.

What the records mean:

- Paths are the arguments of the system call as the process passed them:
  possibly relative, never resolved, at most 127 bytes kept. The directory
  descriptor of openat, unlinkat and renameat2 is not recorded.
- The path and the sample of a WRITE are read from the memory of the
  process when the call is entered. Another thread of the process, or a
  process that shares its memory, can change them before the kernel uses
  them, so a record can differ from what the call actually did.
- Inode numbers are reused after a file is deleted. dev is the internal
  device number of the kernel, not the st_dev value that stat(2) returns;
  the schema shows how to convert one to the other.
- pid and ppid are process IDs as seen in the initial PID namespace; uid is
  the real user ID, not the effective one.

Security scope:

- The daemon does not defend itself against root: a root user can stop it,
  detach or unload its programs and change its output file.
- The output file holds the paths and process names of the file activity
  of every user. It is created readable only by root; treat copies of it as
  sensitive.

Scope of this release:

- Tested on one configuration: Ubuntu 24.04, x86_64, kernel 6.8.0-149-generic.
- No packages, no service unit, no rotation, no exporters and no Kubernetes
  metadata: the output is one local JSONL file.

## The dry_run field

The eBPF map global_config has a field named dry_run. It is reserved: the
daemon always sets it to 1, and no eBPF program reads it. Nothing in this
repository blocks or changes a file operation.

## Related tools

Falco, Tetragon and Tracee are runtime security and observability tools for
Linux; their documentation describes what each of them does:
[Falco](https://falco.org/docs/), [Tetragon](https://tetragon.io/docs/),
[Tracee](https://aquasecurity.github.io/tracee/).

FileEviron Observation has no rules or policies to configure: it records
the system calls listed above, subject to the fixed filters described in
its schema, into one local JSONL file.

## Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability and for the
threat model.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Pull requests are not accepted at
this time; issues are welcome.

## Authorship and development methodology

FileEviron Observation is developed by its author, the copyright holder
named in the header of each file. The author defines its design and
requirements and decides on every change and on its publication.

Development uses AI assistance under the direction of the author. Two
models are named here for the roles they had: Opus 5.5 reviewed and
validated changes, and Fable 5.2 performed static security analysis of the
code. Every change was accepted by the author.

## Measured overhead

The table summarizes three workloads on the VM described under Requirements.
Each had one warm-up without the daemon, excluded from the medians, followed by
three pairs of timed runs, one without the daemon and one with it. Times
and rates are medians. Slowdown compares the two median elapsed times.

| Workload | Without daemon (s) | With daemon (s) | Slowdown | Workload records/s | Daemon CPU (% of one core) | Total JSONL growth (MiB/min) |
|---|---:|---:|---:|---:|---:|---:|
| W1, mixed tools | 2.674 | 2.775 | 3.8% | 9,980 | 5.0 | 155.12 |
| W2, synthetic file I/O | 0.717 | 1.121 | 56.4% | 194,187 | 60.7 | 3,072.21 |
| W3, archive extraction | 0.318 | 0.418 | 31.5% | 123,242 | 47.8 | 1,902.25 |

W1 used gzip, tar, sed, Git, SQLite and a shared file mapping. W2 created,
wrote, read and removed 2,048 files using 4 KiB I/O blocks. W3 unpacked a tar archive of
approximately 207 MiB. The record rate counts observations attributed to the
workload and its descendants during the timed interval. JSONL growth includes
all processes through the drain period, divided by the workload duration.
Daemon CPU uses the same duration and includes drain time in the CPU sample.

W1 and W3 reported zero drops in all three runs. W2 had 131,072 expected
READ records in each run. The missing counts were 57,503, 57,729 and 48,540
(37.03% to 44.04%). Every expected CREATE, WRITE and UNLINK was recorded in
all three runs. Each run reported DROPPED and ended with exit code 3.
In each of these three runs, dropped_total in STOPPED equalled the number of missing READ records.
The 1 MiB ring buffer is shared across processes. Its reservation-failure
counter is aggregate and carries no action type. The READ counts above
come from matching the workload files to the observations. For other
workloads, inspect DROPPED, the counters in STOPPED and the exit code
alongside the workload's own counts when available.
