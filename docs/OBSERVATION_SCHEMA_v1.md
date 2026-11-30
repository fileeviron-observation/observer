<!--
SPDX-FileCopyrightText: 2026 Vladimir Lazov
SPDX-License-Identifier: Apache-2.0
-->

# Canonical Observation Schema v1

## Change log

schema_version stays 1. Version 1 has preview status. Until the
first stable release, the fields, values and records of version 1 may still
change, including their meaning; every change is listed in this change log.
From the first stable release on, version 1 is frozen: consumers ignore
fields they do not know and reject an unknown schema_version, and any
change of the meaning of an existing field, value or record requires a new
schema_version.

Preview revision, 2026-11-29. The coverage section now gives the
observed results for three writes on the tested kernel. This revision
documents test coverage and preserves the JSON format and field meanings.
The Stability contract section now states the rules for the preview and the first stable release.

Preview revision, 2026-11-24. Text only; the output format and the
daemon's behaviour are unchanged.

- The publication status of version 1 is stated above: version 1 is
  published as a preview and may change until the first stable release.

Pre-publication revision, 2026-11-22. Text only; the output format and
the daemon's behaviour are unchanged.

- entropy_sample_score: the race on the WRITE sample is described;
  another thread can change the buffer after the hook read it and before
  the kernel copies it.
- Coverage and limitations: the note on 32-bit system calls is replaced by
  a precise description covering 32-bit entry points (including
  int $0x80 from 64-bit processes) and x32 system calls.

Pre-publication revision, 2026-11-16. Text only; the output format and
the daemon's behaviour are unchanged.

- STOPPED described for a run that stops on a fatal condition: the final
  drain of the ring buffer may be skipped or cut short.
- The list of what the loss counters do not count is extended.
- The timing of the periodic checks (loss counters, free space) is
  described as implemented.
- A failed write can leave an incomplete line; an observation refused
  at the output-size reserve is neither written nor counted; the process
  exit code after a late write or close failure is described.
- STARTED as the first line of a run is qualified for a file that ends
  in an incomplete line.

Pre-publication revision, 2026-11-14.

- Service records added: STARTED, DROPPED, LIMIT_REACHED, STOPPED
  (lines with a status key and no process or action fields).
- event_id redefined: STARTED is 0 and every following line of the run,
  observation or service record, takes the next number; unique within a
  run, not within a file.
- identity gains the value unknown. MSYNC/MUNMAP no longer report
  inode with ino = 0; WRITE no longer reports path_only with an empty
  path.
- entropy_sample_score may be null (WRITE sample not read). The sample
  read is min(count, 256) bytes; a failed read no longer drops the WRITE.
  The documented range is corrected to 3–200.
- New flags path_truncated, path_read_error, path_lossy,
  path2_truncated, path2_read_error, path2_lossy, comm_lossy.
- path, path2 and comm are always valid UTF-8 (U+FFFD substitution).
- RENAME, UNLINK and CREATE are emitted even when a path cannot be read.
- RENAME no longer skips targets shorter than 5 bytes.
- proc_start_time and comm are those of the thread-group leader.
- A file descriptor is resolved only within the process's fd table; fds of
  4096 and above get their own file's identity.
- MMAP skips MAP_ANONYMOUS mappings.
- MUNMAP is emitted at syscall exit, only after a successful munmap;
  bytes is the length of that call.
- MSYNC no longer removes the tracked mapping (description corrected).
- CREATE is described as every openat with O_CREAT.
- Output path, field table, field encodings, clocks, event semantics,
  coverage filters, loss counters and coverage limits documented; references
  to other products removed.

## Overview

A versioned stream of kernel-originated file-activity observations, with
process context, action type, file identity where available, and
operation-specific measurements. It records what happened and does not
evaluate it, and it is not a complete audit of every filesystem
operation (see "Coverage and limitations").

The daemon appends to /var/lib/fileeviron-observation/observations.jsonl
(directory root-owned 0700, file root-owned 0600). Each line is one
independent JSON object, encoded as UTF-8, except after a failed write,
which can leave an incomplete line (see "Output limits and write
errors"). The kernel side records an
observation into a ring buffer; the userspace daemon serializes it.

There are two kinds of line:

- an observation — carries action;
- a service record — carries status; it has no process fields
  (pid, proc_start_time, uid, ppid, comm) and no action.

### Runs and older data

Each start of the daemon is a run. The file is opened for appending; a
run never deletes, rewrites or truncates earlier lines. The daemon writes
a STARTED record with event_id 0 as the first record of every run; if
the file ends in an incomplete line left by a failed write of an earlier
run, STARTED continues that line (see "Output limits and write errors").
Lines that appear before
the first STARTED in a file were written by an earlier, pre-revision
version of the daemon: they are observations in the earlier format (no
service records, no flags, identity only inode or path_only, integer
entropy_sample_score, strings not guaranteed to be valid UTF-8).

## Field reference — observations

| Field | Type | Presence | Meaning |
|---|---|---|---|
| schema_version | integer | always | 1. |
| event_id | integer | always | Position in the run; see "event_id". |
| ts_ns | integer | always | bpf_ktime_get_ns() in the hook: CLOCK_MONOTONIC, nanoseconds, does not advance during suspend. |
| pid | integer | always | Thread-group id (TGID) of the calling process, as seen in the initial (root) PID namespace. |
| proc_start_time | integer | always | Start time of the thread-group leader (`group_leader->start_boottime`): CLOCK_BOOTTIME, nanoseconds, includes suspend. A different clock from ts_ns — do not subtract one from the other. |
| uid | integer | always | Real UID of the calling task (not the effective UID). |
| ppid | integer | always | TGID of the parent (`real_parent->tgid`), root PID namespace. |
| comm | string | always | Name of the thread-group leader (the process name, not a thread name), at most 15 bytes in the kernel; see "Strings". |
| action | string | always | One of the actions below. |
| identity | string | always | inode, path_only or unknown; see "File identity". |
| ino | integer | only when identity is inode | Inode number of the file behind the fd. |
| dev | integer | only when identity is inode | Device of that inode in the kernel's internal encoding; see "dev". |
| bytes | integer | always | Per action; see "bytes". |
| entropy_sample_score | integer or null | always | WRITE: score 3–200, or null when the sample could not be read. Every other action: 0 ("not computed"). |
| path | string | always | Path argument of the syscall (CREATE, RENAME source, UNLINK); empty for other actions or when it could not be read. |
| path2 | string | always | RENAME target; empty for every other action. |
| path_truncated | true | only when true | path is longer than 127 bytes and was cut. |
| path_read_error | true | only when true | path could not be read; path is empty. |
| path_lossy | true | only when true | Invalid UTF-8 in path was replaced by U+FFFD. |
| path2_truncated | true | only when true, RENAME only | As path_truncated, for path2. |
| path2_read_error | true | only when true, RENAME only | As path_read_error, for path2. |
| path2_lossy | true | only when true, RENAME only | As path_lossy, for path2. |
| comm_lossy | true | only when true | Invalid UTF-8 in comm was replaced by U+FFFD. |

A flag key is written only with the value true; an absent flag means
false.

## Field reference — service records

Every service record has schema_version (integer, 1), event_id
(integer), ts_ns (integer) and status (string). Its ts_ns is set in
userspace with clock_gettime(CLOCK_MONOTONIC), the same clock as
bpf_ktime_get_ns().

| status | When | Additional fields |
|---|---|---|
| STARTED | First record of every run, written right after the daemon reports it has started and before any observation of the run. If the file ends in an incomplete line left by a failed write of an earlier run, it continues that line (see "Output limits and write errors"). | daemon_version (string) |
| DROPPED | When a loss counter grew since the previous DROPPED of the run (or since STARTED): checked periodically (see "Periodic checks") and once while stopping. | dropped_total, dropped_new, invalid_total, invalid_new (integers) |
| LIMIT_REACHED | The run stops because of an output limit, before STOPPED. | reason (string: MAX_OUTPUT_BYTES or MIN_FREE_BYTES), output_bytes (integer: file size when the limit was reached), free_bytes (integer, or null if free space could not be read) |
| STOPPED | Last line of a run. With exit_code 0 or 3 it follows the final drain of the ring buffer and the last DROPPED. With exit_code 1, 4 or 5 the run stopped on a fatal condition: the final drain may have been skipped or cut short, and records left in the ring buffer are neither written nor counted. A run can end without STOPPED, and the process can exit with a code other than exit_code (see "Output limits and write errors"). | dropped_total, invalid_total, exit_code (integers) |

`*_total` are counts for the current run; `*_new` are the growth since the
previous DROPPED of the run. exit_code is the code the daemon exits
with: 0 done, 1 failure, 3 done but observations were dropped,
4 output write error, 5 output limit reached.

### Periodic checks

The kernel loss counter (for DROPPED) and free space are checked at most
once every 10 seconds, after the daemon has processed the records available
at that moment. While records keep arriving faster than the daemon writes
them, the check can be postponed until the load pauses, the run stops or a
limit is reached. Free space is also checked, separately, after every
1 MiB written (see "Output limits and write errors").

### What the loss counters count — and what they do not

- `dropped_*`: observations a hook tried to record but could not, because
  the kernel ring buffer had no room (failed bpf_ringbuf_reserve).
- `invalid_*`: ring-buffer records of the wrong size, discarded by the
  daemon.

They do not count, among others:

- syscalls outside the hooked set or filtered by design (see "Coverage and
  limitations");
- a writev whose first iovec cannot be read;
- hook runs the kernel can skip (for example while another BPF program is
  running on the same CPU);
- records lost because writing the output file failed;
- records still in the ring buffer when the run stops on a fatal condition
  (STOPPED with exit_code 1, 4 or 5, or no STOPPED): the final drain
  was skipped or cut short;
- an observation whose line does not fit before the 4096-byte reserve below
  MAX_OUTPUT_BYTES: it is not written, and the run ends with
  LIMIT_REACHED;
- records of hook runs still in progress when the final drain ended:
  detaching the hooks does not wait for runs already in progress, so their
  records (and records queued behind a record not yet complete) are not
  written, and their failed reservations can come after the counter was
  last read;
- activity before the hooks are attached or after they are detached.

A run without DROPPED therefore does not prove that nothing happened that
was not recorded.

### Output limits and write errors

- The daemon refuses to start (exit 1) when the file has no room for the
  STARTED record plus a 4096-byte reserve below MAX_OUTPUT_BYTES
  (4 GiB), or when free space is below MIN_FREE_BYTES (512 MiB). If
  STARTED cannot be written, the daemon exits without becoming started.
- Observations and periodic DROPPED records stop 4096 bytes before
  MAX_OUTPUT_BYTES; that reserve holds the closing LIMIT_REACHED,
  DROPPED and STOPPED. An observation whose line would reach into the
  reserve is refused before the file physically reaches MAX_OUTPUT_BYTES:
  it is not written, it is not counted in dropped_total or
  invalid_total, and the run ends with LIMIT_REACHED (reason
  MAX_OUTPUT_BYTES). A line that does not fit is not written at all.
- Free space is checked after every 1 MiB written and by the periodic check
  (see "Periodic checks"); below MIN_FREE_BYTES the run ends with
  LIMIT_REACHED.
- A failed write can leave part of the failing line in the file, so the
  file can end with an incomplete line (no closing newline). A later run
  appends to the file as it is: its STARTED record then continues that
  incomplete line, and the combined line is not valid JSON. After a
  failed write nothing more is written, service records included: such a
  run may have no STOPPED, and the failure is not recorded in the file.
  It is reported on stderr with exit code 4, unless the run had already
  stopped on an earlier fatal condition: then that condition's code is kept
  and the write failure is not reported separately.
- If flushing or closing the file fails after STOPPED was written,
  STOPPED keeps the code it was written with: a run whose STOPPED shows
  0 or 3 then exits with 4, and a run whose STOPPED shows a fatal code
  exits with that code.

## event_id

STARTED has event_id 0. Every following line of the same run —
observation or service record — has the previous line's event_id plus
one, so the first line after STARTED is 1 whatever its kind. There is no
separate sequence for observations. event_id is unique within a run (from
one STARTED to the next), not within the file.

Its order is the order the daemon wrote the lines, not a kernel event
sequence: hooks on different CPUs submit concurrently and are drained by
one consumer. Use ts_ns for "what happened before what".

## Event semantics

- MMAP and MUNMAP are facts: they are emitted at syscall exit, only
  when the call succeeded.
- Every other action is an attempt: emitted at syscall entry, before
  the kernel acts. The call may still fail; for example, a WRITE to a
  descriptor opened read-only is observed even though the call returns
  EBADF, and CREATE is observed for an openat that then fails.

## Action taxonomy

| Action | Syscalls | identity | path / path2 | bytes |
|---|---|---|---|---|
| CREATE | openat with O_CREAT | path_only, or unknown if no path was captured | path = path argument | 0 |
| READ | read | always inode | empty | requested count |
| WRITE | write, pwrite64, writev | inode, or unknown if the fd did not resolve | empty | count (writev: first iovec length) |
| RENAME | rename, renameat2 | path_only, or unknown if neither path was captured | path = source, path2 = target | 0 |
| UNLINK | unlink, unlinkat | path_only, or unknown if no path was captured | path = path argument | 0 |
| MMAP | mmap (success) | inode, or unknown if the fd did not resolve | empty | length argument |
| MSYNC | msync of a tracked mapping | inode, or unknown if the mapping's fd did not resolve | empty | length of the tracked mapping |
| MUNMAP | munmap of a tracked mapping (success) | as MSYNC | empty | len argument of that munmap call |

All three write syscalls produce the same action, WRITE.

## File identity

- inode — the file behind the descriptor was resolved through the
  process's fd table; ino and dev are present. A descriptor at or above
  the table's max_fds has no identity.
- path_only — no inode is available at this syscall entry point; the
  file is identified by the captured path (path, and for RENAME path2).
  ino/dev are absent.
- unknown — neither an inode nor a captured path is available (the
  descriptor did not resolve, or the path could not be read or is empty).
  ino/dev are absent.

ino/dev are omitted, never written as 0 or null; check key
presence. An inode number is not a permanent identifier: file systems
reuse inode numbers after a file is deleted, so ino/dev identify a file
only within its lifetime.

### dev

dev is the kernel's internal device number s_dev =
`(major << 20) | minor`, not the st_dev value stat(2) returns. From a
stat result: `dev = (major(st_dev) << 20) | minor(st_dev)`. On some file
systems (for example overlayfs, btrfs) the device reported by stat can
differ from the superblock device, so the two may not match.

## bytes

- READ — the requested count at syscall entry, not the bytes read.
- WRITE (write, pwrite64) — the count argument.
- WRITE (writev) — the length of the first iovec only.
- MMAP — the length argument of the successful mmap.
- MSYNC — the length of the tracked mapping, not the msync length.
- MUNMAP — the len argument of the successful munmap call.
- CREATE, RENAME, UNLINK — always 0.

## entropy_sample_score

For WRITE the hook reads the first min(count, 256) bytes of the buffer
(for writev, of the first iovec). The score uses the first 64 of them:
the number u of distinct byte values among those 64 bytes, scaled as
`u * 200 / 64` with integer division — steps of 3.125 before truncation,
so the range is 3 (one distinct value) to 200 (64 distinct values).

- It is not Shannon entropy and not a whole-file or whole-write
  measure, and it implies no judgement about the activity.
- null means the sample could not be read (for example the buffer is in
  a page that is not resident, or the pointer is invalid); the WRITE is
  still recorded. null is not the same as a low score.
- Race. The sample is read from the process's memory at syscall entry.
  Another thread of the same process (or a process sharing the memory) can
  change the buffer before the kernel copies it, so the score can describe
  data other than the data actually written. This is a known limitation of
  reading at syscall entry.
- For every action other than WRITE the value is 0, meaning "not
  computed".

## Strings: path, path2, comm

- Origin. path and path2 are the path arguments as the process
  passed them, read from its memory at syscall entry: possibly relative,
  never resolved or canonicalized. The dirfd of openat, unlinkat and
  renameat2 is not recorded, and neither are flags such as AT_REMOVEDIR
  or RENAME_EXCHANGE.
- Race. Another thread of the same process (or a process sharing the
  memory) can change the string after the hook read it and before the
  kernel copies it, so the recorded path can differ from the one the call
  used. This is a known limitation of reading at syscall entry.
- Length. At most 127 bytes are kept. `*_truncated` is set when the
  string is longer; a string of exactly 127 bytes is complete and not
  flagged. When completeness cannot be checked (the byte after the 127th
  cannot be read) the path is reported as truncated.
- Read error. When the path cannot be read at all (for example it lies
  in a page that is not resident), the field is empty and `*_read_error` is
  set; the event is still emitted. Truncation and read error are
  independent for path and path2.
- UTF-8. Valid UTF-8 is kept unchanged. Each maximal invalid sequence
  is replaced by U+FFFD and `*_lossy` is set. When a truncated string ends
  in an incomplete character, that character is dropped; this alone does
  not set `*_lossy`. comm is cut by the kernel at 15 bytes, so a 15-byte
  comm is treated as possibly truncated in the same way.
- Escaping. " and `\` are backslash-escaped, newline and carriage
  return become `\n` and `\r`, every other byte 0x01–0x1F becomes
  `\u00XX`. Other characters are written as UTF-8.

## Coverage filters

These filters limit what is observed. The absence of an observation is
therefore not proof that no such activity happened.

- READ, WRITE (all three syscalls): calls with a count below 64 bytes
  are not observed (for writev, the first iovec length).
- WRITE via writev: only the first iovec is observed; if the
  iovec array itself cannot be read, the call is not observed.
- READ: descriptors 0–2 are not observed, and a read is observed only
  when the descriptor resolves to an inode.
- CREATE: only openat calls with O_CREAT.
- MMAP: only successful MAP_SHARED mappings with PROT_WRITE, of a
  descriptor ≥ 3, not MAP_ANONYMOUS.
- MSYNC, MUNMAP: only for mappings recorded by MMAP, matched by process
  and exact start address (see below).
- The daemon's own activity is excluded; every UID, including root, is
  observed.

## Coverage and limitations

- Hooked syscalls: read, write, writev, pwrite64, openat,
  rename, renameat2, unlink, unlinkat, mmap, msync, munmap.
  Not covered, among others: open, creat, openat2 (musl-based
  programs call open directly), renameat, pread64, readv,
  pwritev, pwritev2, sendfile, splice, copy_file_range,
  ftruncate, link, mprotect, mremap, O_TMPFILE creation, and
  asynchronous I/O.
- io_uring operations do not pass through the syscall tracepoints
  and are not observed.
- 32-bit, int $0x80 and x32 system calls (x86_64). The daemon's BPF
  programs are attached to the per-syscall tracepoint events in the
  syscalls event subsystem (BPF_PROG_TYPE_TRACEPOINT, via perf). The
  calls listed below still reach the kernel's generic syscall entry and
  exit tracepoints, but the perf-backed per-syscall handlers
  (perf_syscall_enter(), perf_syscall_exit()) return before invoking
  BPF, so the daemon does not record them.
  - 32-bit entry paths: system calls made through int $0x80,
    SYSENTER, and the 32-bit SYSCALL entry path, including int $0x80
    issued by a 64-bit process. On the tested x86_64 configuration with
    CONFIG_IA32_EMULATION=y and CONFIG_FTRACE_SYSCALLS=y, the kernel
    marks these calls as compat calls through TS_COMPAT, and
    trace_get_syscall_nr() rejects them, so the per-syscall handler
    returns before invoking BPF.
  - x32 system calls: system calls with the x32 bit
    (`__X32_SYSCALL_BIT`, 0x40000000) set in the number. On the tested
    kernel (Ubuntu 24.04, 6.8.0-149-generic, built without
    CONFIG_X86_X32_ABI), they are rejected by native dispatch and return
    ENOSYS; the per-syscall handlers also reject the encoded number as
    greater than or equal to NR_syscalls. With CONFIG_X86_X32_ABI=y,
    valid x32 calls are executed through x32_sys_call() but are still
    not recorded: the encoded number is greater than or equal to
    NR_syscalls. When both CONFIG_IA32_EMULATION=y and
    CONFIG_FTRACE_SYSCALLS=y, trace_get_syscall_nr() also rejects them
    earlier as compat calls through in_x32_syscall().

  Runtime evidence. Three writes were tested from one 64-bit process on
  Ubuntu 24.04 x86_64, kernel 6.8.0-149-generic. The native write
  succeeded and produced exactly one matching WRITE. The x32 write
  returned ENOSYS with x32 disabled. The int $0x80 write succeeded
  and its file contents were verified. Neither of these last two cases
  produced a matching WRITE. The run reported zero drops.

  Source analysis. The explanation of the entry paths is based on
  upstream Linux v6.8 and Ubuntu 6.8.0-147.147. The x32-enabled case,
  other 32-bit entry paths and 32-bit executables were outside the three
  runtime cases. These statements apply
  only to BPF_PROG_TYPE_TRACEPOINT programs attached through the
  per-syscall tracepoint events. They do not establish the corresponding
  behavior for raw_tracepoint or tp_btf programs attached to the
  generic sys_enter/sys_exit tracepoints.
- Mappings (MSYNC/MUNMAP). A tracked mapping is keyed by process and
  the exact start address returned by mmap.
  - msync or munmap at an address inside the mapping but different from
    its start does not match and is not observed.
  - A successful munmap that starts exactly at the tracked start address
    matches even when it unmaps only part of the mapping: MUNMAP is emitted
    with bytes equal to the requested length, and the whole tracked
    entry is removed, so the rest of the mapping is no longer tracked.
  - A failed munmap (for example munmap(addr, 0)) emits nothing and
    leaves the mapping tracked.
  - mremap and mprotect are not followed; a mapping made with
    PROT_READ and later made writable is not tracked; a child after
    fork is not matched to the parent's mappings.
  - A process that exits without munmap leaves its entry until it is
    evicted (the table holds 16384 entries); if the same PID later maps at
    the same address, events may be attributed to the earlier mapping.
- Paths are syscall arguments read at entry (see "Strings").
- The runtime results above cover Ubuntu 24.04 x86_64, kernel 6.8.0-149-generic.

## Stability contract

Downstream consumers (CLI/TUI/API) must depend only on this JSON
schema — the field names, types, and per-action semantics documented
above — and never on the internal record layout of the kernel side, its
in-memory byte order, or any BPF map internals. The JSON lines are the
contract. During preview, the change log tracks changes to fields, values
and records, including their meaning. From the first stable release onward,
consumers ignore unknown fields and reject unknown schema versions. Changing
the meaning of an existing field, value or record requires a new
schema_version from that release onward.
