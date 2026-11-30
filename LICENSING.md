<!--
SPDX-FileCopyrightText: 2026 Vladimir Lazov
SPDX-License-Identifier: Apache-2.0
-->

# Licensing

This repository is not covered by a single license. Every file of the
project's own work states its license in an SPDX-License-Identifier line
and its copyright holder in the copyright notice in the file header,
following version 3.3 of the REUSE Specification. The license texts in the
LICENSES directory and REUSE.toml are not such files and carry no such
header: the REUSE Specification does not require one for them.

## Licenses by component

| Component | Files | License |
|---|---|---|
| Observation daemon (userspace) | fileeviron.c | Apache-2.0 |
| eBPF programs | fileeviron.bpf.c | GPL-2.0-only OR BSD-2-Clause |
| Command-line tool | tools/fileeviron, tools/fileeviron_cli.py | Apache-2.0 |
| Tests | tests/smoke_test.py | Apache-2.0 |
| Build files | Makefile, .gitignore | Apache-2.0 |
| Documentation | README.md, SECURITY.md, CONTRIBUTING.md, LICENSING.md, docs/OBSERVATION_SCHEMA_v1.md | Apache-2.0 |

The compiled eBPF object declares the license string Dual BSD/GPL to the
kernel. The kernel treats this string as compatible with the GPL, which the
eBPF programs need in order to use helper functions that are available
only to GPL-compatible programs. The license of the source file itself is
the SPDX expression in the table above.

## Holder of the copyright

All files of the project's own work have one copyright holder: the person
named in the copyright notice in the header of each of these files. The
texts in the LICENSES directory are the texts of the licenses themselves;
they are not the holder's work.

## License texts and REUSE.toml

The full license texts are in the LICENSES directory:

- LICENSES/Apache-2.0.txt
- LICENSES/GPL-2.0-only.txt
- LICENSES/BSD-2-Clause.txt

REUSE.toml contains only the version of its format. It has no annotations,
because every covered file carries its own license and copyright lines.

## vmlinux.h

vmlinux.h is not part of this repository. The build creates it from the
BTF type information of the kernel on the build machine
(/sys/kernel/btf/vmlinux) using bpftool, and .gitignore excludes it.

## No LICENSE file in the root directory

The root directory has no LICENSE file. A single license text there would
suggest that one license covers every file, which is not true for the eBPF
programs. The license of each file is given by its own SPDX lines and by
the texts in the LICENSES directory.

## No NOTICE file

The project has no NOTICE file, because it has no notices that would have
to be distributed with the code under the Apache-2.0 license.
