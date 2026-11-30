<!--
SPDX-FileCopyrightText: 2026 Vladimir Lazov
SPDX-License-Identifier: Apache-2.0
-->

# Security policy

## Supported versions

Only the latest preview release is supported.

## Reporting a vulnerability

Please report a vulnerability privately, through the private vulnerability
reporting of this GitHub repository: on the "Security and quality" tab of
the repository, choose "Report a vulnerability". Do not open a public issue
for a vulnerability, and do not include other people's data in a report.

Reports are handled on a best-effort basis. No response time is promised.

## Scope and threat model

FileEviron Observation runs as root and loads eBPF programs into the
kernel. It only observes file activity: it does not block or change any
operation.

Out of scope: an attacker who already has root privileges. Such an attacker
can stop the daemon, detach or unload its programs and change its output
file; the daemon does not defend itself against root.

In scope: what a local user without root privileges can do to the daemon,
to its output or to the people who read it. Known limitations of this kind
are documented, among them:

- Loss of observations. All processes share one ring buffer of 1 MiB, and
  any local user can make hooked system calls faster than the daemon writes
  their records. Losses are reported with DROPPED records, with
  dropped_total in STOPPED and with exit code 3, but the loss counters do
  not cover every case.
- Stopping the daemon through free space. If /var/lib is on a file system
  that unprivileged users can write to, any such user can bring its free
  space below 512 MiB, and the daemon stops with exit code 5.
- Delays under load. Under sustained load the periodic loss report, the
  free-space check and the reaction to SIGTERM can be postponed until the
  load pauses.
- Paths and write samples read at system call entry. Another thread of the
  calling process, or a process that shares its memory, can change a path
  or a write buffer after the eBPF program has read it and before the
  kernel uses it, so a record can differ from what the call actually did.

Also in scope: the protection of the output file and of the directories
leading to it, and the output of the command-line tool, which shows
control, text-direction and invisible characters of recorded strings in
escaped form in its human-readable output.

The full list of limitations is in the "Limitations" section of
[README.md](README.md) and in the schema,
[docs/OBSERVATION_SCHEMA_v1.md](docs/OBSERVATION_SCHEMA_v1.md).

## Sensitive data

The output file, /var/lib/fileeviron-observation/observations.jsonl, holds
the paths and process names of the file activity of every user on the
host. The daemon creates it readable only by root. Treat copies of it as
sensitive.
