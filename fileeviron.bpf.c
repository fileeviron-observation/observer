// SPDX-FileCopyrightText: 2026 Vladimir Lazov
// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
// FileEviron Observation - eBPF file-activity observer.
// Observation only: does not evaluate, does not make decisions, does not block.
//
// Hooks (tracepoints): rename, renameat2, unlink, unlinkat, write, writev,
//   pwrite64, openat, read, mmap (enter+exit), msync, munmap (enter+exit).

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

// --- Constants ----------------------------------------------------------------

#define TASK_COMM_LEN        16
#define MAX_PATH             128
#define ENTROPY_SAMPLE_SIZE  256

/* enabled gates every attached hook. dry_run is a reserved field: userspace
 * always writes 1 and no hook reads it. */
struct fw_config {
    __u32 enabled;
    __u32 dry_run;
};

struct write_sample {
    __u8  buf[ENTROPY_SAMPLE_SIZE];
    __u32 size;
};

/* Key for mmap tracking: (process, mapped address) */
struct mmap_key {
    __u32 pid;
    __u32 _pad;
    __u64 addr;
};

/* Value for mmap tracking: length + backing-file identity captured at
 * mmap-enter (fd is only available there; addr is only available at
 * mmap-exit, so identity is carried through mmap_pending -> mmap_track).
 * has_identity is 1 only when the fd-table walk resolved the backing inode;
 * ino/dev are meaningful only then. */
struct mmap_info {
    __u64 len;
    __u64 ino;
    __u64 dev;
    __u32 has_identity;
    __u32 _pad;
};

/* One in-flight munmap call (sys_enter_munmap -> sys_exit_munmap). */
struct munmap_args {
    __u64 addr;
    __u64 len;
};

/* --- Canonical Observation Schema -------------------------------------------
 * fw_observation is a raw, uninterpreted record of what a hook observed at
 * the syscall entry/exit where it fired.
 *
 * Field semantics - read before consuming this data:
 *   - entropy_sample_score is an APPROXIMATE byte-diversity score computed
 *     over the first ENTROPY_CHECK_SIZE (64) bytes of a write buffer only. It
 *     is NOT Shannon entropy, and it is NOT computed over the full write.
 *     For WRITE it is valid only when FW_OBS_F_SAMPLE_UNREAD is clear; for
 *     every other action it is 0 ("not computed for this action").
 *   - bytes for READ is the REQUESTED size argument at syscall entry
 *     (sys_enter_read has no return value yet) - NOT the actual bytes read.
 *   - bytes for WRITEV covers the FIRST iovec ONLY; remaining iovecs in the
 *     same writev() call are not observed.
 *   - bytes for MUNMAP is the length argument of the successful munmap call.
 *   - RENAME, UNLINK, and CREATE identify the file by path (path_only): at
 *     these syscall entry points the kernel does not expose an inode the way
 *     the write/read/mmap paths do via the process fd table. When no path
 *     could be captured (read error or empty string), identity is unknown.
 *   - identity_kind: 0 = path_only, 1 = inode (ino/dev valid),
 *     2 = unknown (neither an inode nor a captured path is available).
 *   - flags: FW_OBS_F_* bits below. path/path2 are read independently, so
 *     their truncated / read-error bits are independent.
 */
enum fw_obs_action {
    FW_OBS_CREATE = 0,
    FW_OBS_READ,
    FW_OBS_WRITE,
    FW_OBS_RENAME,
    FW_OBS_UNLINK,
    FW_OBS_MMAP,
    FW_OBS_MUNMAP,
    FW_OBS_MSYNC,
};

#define FW_ID_PATH_ONLY  0
#define FW_ID_INODE      1
#define FW_ID_UNKNOWN    2

#define FW_OBS_F_PATH_TRUNCATED    (1u << 0)  /* path longer than 127 bytes */
#define FW_OBS_F_PATH_READ_ERROR   (1u << 1)  /* path could not be read; path is empty */
#define FW_OBS_F_PATH2_TRUNCATED   (1u << 2)  /* same, for path2 (RENAME only) */
#define FW_OBS_F_PATH2_READ_ERROR  (1u << 3)
#define FW_OBS_F_SAMPLE_UNREAD     (1u << 4)  /* WRITE: sample not read, no score */

struct fw_observation {
    __u32 schema_version;   /* set to 1 */
    __u64 ts_ns;            /* bpf_ktime_get_ns() at the hook */
    __u32 pid;
    __u64 proc_start_time;  /* group leader's start_boottime */
    __u32 uid;
    __u32 ppid;
    char  comm[TASK_COMM_LEN]; /* group leader's comm (process name) */
    __u32 action;           /* enum fw_obs_action */
    __u8  identity_kind;    /* FW_ID_* */
    __u64 ino;              /* valid only when identity_kind == FW_ID_INODE */
    __u32 dev;              /* valid only when identity_kind == FW_ID_INODE */
    __u64 bytes;            /* semantics differ per action - see comment above */
    __u32 entropy_sample_score;  /* approximate; see comment above */
    char  path[MAX_PATH];        /* syscall path argument as read at syscall entry */
    char  path2[MAX_PATH];       /* rename target only; empty otherwise */
    __u64 flags;                 /* FW_OBS_F_*; after path2, offset 352; record size 360 */
};

// --- Maps ---------------------------------------------------------------------

/* Canonical observation stream. Carries raw fw_observation records;
 * consumed in userspace and written to
 * /var/lib/fileeviron-observation/observations.jsonl. */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1024 * 1024);
} observations SEC(".maps");

/* Operational metric, NOT part of the observations.jsonl schema. Counts
 * ONLY failed bpf_ringbuf_reserve() calls against the `observations`
 * ringbuf above (the only emission path, inside
 * emit_observation() below) - i.e. an event this hook attempted to record
 * but could not, because the ringbuf had no room. Does not cover userspace-
 * side consumer backlog or any other loss mechanism. Per-CPU: each CPU only
 * ever touches its own slot, so no atomic add is needed; the userspace
 * daemon sums all CPUs to get the true total and reports its growth.
 *
 * Name kept to 12 bytes (`obs_rsv_fail`): the kernel truncates BPF object
 * names to BPF_OBJ_NAME_LEN-1 = 15 bytes, so a longer name would be loaded
 * under a different, truncated name than any exact-name lookup expects. */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} obs_rsv_fail SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct fw_config);
} global_config SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct write_sample);
} write_buf SEC(".maps");

/* Transient: records qualifying mmap syscall while in-flight (enter->exit).
 * Key = pid_tgid (per-thread unique); value = mapped length + file identity. */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, __u64);
    __type(value, struct mmap_info);
} mmap_pending SEC(".maps");

/* Confirmed MAP_SHARED|PROT_WRITE file mappings: (pid, addr) -> len + file identity.
 * Populated by sys_exit_mmap. Read (not removed) by sys_enter_msync on every
 * flush of the same mapping; removed only by sys_exit_munmap after a
 * successful munmap whose address is exactly the tracked start address.
 * A process that exits without ever calling munmap leaves its entry here
 * until the LRU evicts it. */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 16384);
    __type(key, struct mmap_key);
    __type(value, struct mmap_info);
} mmap_track SEC(".maps");

/* Transient: every munmap call in flight (enter->exit). Key = pid_tgid;
 * value = the call's addr and len. Removed at sys_exit_munmap.
 * Name is 14 bytes, within the kernel's 15-byte object-name limit. */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, __u64);
    __type(value, struct munmap_args);
} munmap_pending SEC(".maps");

/* Stores this FileEviron Observation process's own PID; every attached hook
 * reads it for self-exclusion (never observe the observer's own activity). */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} self_pid_map SEC(".maps");

// --- Helper functions --------------------------------------------------------

/*
 * Approximate byte-diversity score over the first ENTROPY_CHECK_SIZE (64)
 * bytes of the sample only: the number of distinct byte values among them,
 * scaled as unique * 200 / 64. A bounded loop keeps the verifier within its
 * limits. Not Shannon entropy.
 */
#define ENTROPY_CHECK_SIZE 64
static __always_inline __u32 approx_entropy(const __u8 *buf, __u32 size)
{
    __u8 seen[32] = {};
    __u32 unique = 0;
    __u32 i;

    #pragma unroll
    for (i = 0; i < ENTROPY_CHECK_SIZE; i++) {
        __u8 b   = buf[i];
        __u8 idx = b >> 3;
        __u8 bit = 1 << (b & 7);
        if (!(seen[idx] & bit)) {
            seen[idx] |= bit;
            unique++;
        }
    }

    /* unique: 1-ENTROPY_CHECK_SIZE, score: 3-200 */
    return (unique * 200) / ENTROPY_CHECK_SIZE;
}


/* Resolve the backing inode+dev for an open fd by walking the task's fd
 * table. The only bound is the table's own max_fds: an fd at or above it has
 * no identity, and no slot outside fdt->fd[0 .. max_fds-1] is ever read. The
 * index is used only to form the address passed to bpf_probe_read_kernel.
 * Returns 1 on success, 0 on failure; caller must not build/use an identity
 * from *ino or *dev on failure (missing is better than a wrong identity). */
static __always_inline int fd_to_inode_dev(struct task_struct *t, __u32 fd, __u64 *ino, __u64 *dev)
{
    struct files_struct *files = BPF_CORE_READ(t, files);
    if (!files) return 0;
    struct fdtable *fdt = BPF_CORE_READ(files, fdt);
    if (!fdt) return 0;
    unsigned int max_fds = BPF_CORE_READ(fdt, max_fds);
    if (fd >= max_fds) return 0;
    struct file **fda = BPF_CORE_READ(fdt, fd);
    if (!fda) return 0;

    struct file *fp = NULL;
    if (bpf_probe_read_kernel(&fp, sizeof(fp), &fda[fd]) != 0 || !fp)
        return 0;

    struct inode *inode = BPF_CORE_READ(fp, f_inode);
    if (!inode) return 0;

    *ino = BPF_CORE_READ(inode, i_ino);
    struct super_block *sb = BPF_CORE_READ(inode, i_sb);
    if (!sb) return 0;
    *dev = (__u64)BPF_CORE_READ(sb, s_dev);
    return 1;
}

/* Process identity, the same in every hook: the start time and the name of
 * the thread-group leader, so that all threads of one process carry the same
 * (pid, proc_start_time) and comm is the process name, not a thread name.
 * On a failed read comm stays empty. */
static __always_inline void proc_identity(struct task_struct *task, char *comm, __u64 *start_time)
{
    *start_time = BPF_CORE_READ(task, group_leader, start_boottime);
    if (BPF_CORE_READ_STR_INTO((char (*)[TASK_COMM_LEN])comm, task, group_leader, comm) < 0)
        comm[0] = '\0';
}

/* Reads a syscall path argument into dst (MAX_PATH bytes). On a read error
 * dst is empty and err_bit is set. truncated_bit is set only when the string
 * is longer than MAX_PATH-1 bytes: when the read filled the buffer, the byte
 * at offset MAX_PATH-1 is checked, so a string of exactly MAX_PATH-1 bytes is
 * not truncated. If that byte cannot be read, completeness is unknown and the
 * path is reported as truncated. */
static __always_inline void read_user_path(char *dst, const char *upath, __u32 *flags,
                                           __u32 truncated_bit, __u32 err_bit)
{
    long slen = bpf_probe_read_user_str(dst, MAX_PATH, upath);
    if (slen < 0) {
        dst[0] = '\0';
        *flags |= err_bit;
        return;
    }
    if (slen == MAX_PATH) {
        char next = 0;
        if (bpf_probe_read_user(&next, 1, upath + (MAX_PATH - 1)) != 0 || next != 0)
            *flags |= truncated_bit;
    }
}

/* Reads the entropy sample of a write buffer: min(count, ENTROPY_SAMPLE_SIZE)
 * bytes. Callers guarantee count >= ENTROPY_CHECK_SIZE (64), so the bytes the
 * score uses are always inside the bytes read. Returns the score, or sets
 * FW_OBS_F_SAMPLE_UNREAD and returns 0 when the sample cannot be read. */
static __always_inline __u32 write_sample_score(const void *user_buf, __u64 count, __u32 *flags)
{
    __u32 buf_key = 0;
    struct write_sample *sample = bpf_map_lookup_elem(&write_buf, &buf_key);
    if (!sample) {
        *flags |= FW_OBS_F_SAMPLE_UNREAD;
        return 0;
    }

    __u32 read_size = ENTROPY_SAMPLE_SIZE;
    if (count < ENTROPY_SAMPLE_SIZE)
        read_size = (__u32)count;

    if (!user_buf || bpf_probe_read_user(sample->buf, read_size, user_buf) != 0) {
        *flags |= FW_OBS_F_SAMPLE_UNREAD;
        return 0;
    }
    return approx_entropy(sample->buf, read_size);
}

/* Emits one raw fw_observation record. Zero-initialised, then filled.
 * comm/path/path2 are optional (pass NULL when the calling hook has none);
 * dev is truncated to __u32 to match the fw_observation field width (same
 * truncation every caller in this file applies before passing dev in).
 * ino/dev are stored only for FW_ID_INODE.
 * This function writes to the observations ringbuf and, on a failed
 * reserve, increments the obs_rsv_fail counter. */
static __always_inline void emit_observation(
    __u32 action, __u32 pid, __u64 proc_start_time, __u32 uid, __u32 ppid,
    const char *comm, __u8 identity_kind, __u64 ino, __u32 dev, __u32 flags,
    __u64 bytes, __u32 entropy_sample_score,
    const char *path, const char *path2)
{
    struct fw_observation *o = bpf_ringbuf_reserve(&observations, sizeof(*o), 0);
    if (!o) {
        __u32 ctr_key = 0;
        __u64 *fail_count = bpf_map_lookup_elem(&obs_rsv_fail, &ctr_key);
        if (fail_count) (*fail_count)++;
        return;
    }

    __builtin_memset(o, 0, sizeof(*o));

    o->schema_version       = 1;
    o->ts_ns                = bpf_ktime_get_ns();
    o->pid                  = pid;
    o->proc_start_time      = proc_start_time;
    o->uid                  = uid;
    o->ppid                 = ppid;
    if (comm)
        bpf_probe_read_kernel_str(o->comm, sizeof(o->comm), comm);
    o->action                = action;
    o->identity_kind         = identity_kind;
    o->ino                   = identity_kind == FW_ID_INODE ? ino : 0;
    o->dev                   = identity_kind == FW_ID_INODE ? dev : 0;
    o->flags                 = flags;
    o->bytes                 = bytes;
    o->entropy_sample_score  = entropy_sample_score;
    if (path)
        bpf_probe_read_kernel_str(o->path, sizeof(o->path), path);
    if (path2)
        bpf_probe_read_kernel_str(o->path2, sizeof(o->path2), path2);

    bpf_ringbuf_submit(o, 0);
}

// --- Hook 1: rename ----------------------------------------------------------

/* RENAME is emitted for every call, whatever the length of either path; a
 * path that cannot be read is left empty and flagged. Identity is path_only
 * when at least one of the two paths was captured, unknown otherwise. */
SEC("tp/syscalls/sys_enter_rename")
int handle_rename(struct trace_event_raw_sys_enter *ctx)
{
    __u32 cfg_key = 0;
    struct fw_config *cfg = bpf_map_lookup_elem(&global_config, &cfg_key);
    if (!cfg || !cfg->enabled) return 0;

    __u32 uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    /* All UIDs are observed, including root. */

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;

    /* Observer self-exclusion: never observe this daemon's own activity. */
    __u32 self_key = 0;
    __u32 *self_pid = bpf_map_lookup_elem(&self_pid_map, &self_key);
    if (!self_pid || *self_pid == pid) return 0;

    __u32 flags = 0;
    const char *newpath = (const char *)ctx->args[1];
    char newname[MAX_PATH] = {};
    read_user_path(newname, newpath, &flags, FW_OBS_F_PATH2_TRUNCATED, FW_OBS_F_PATH2_READ_ERROR);

    const char *oldpath = (const char *)ctx->args[0];
    char oldname[MAX_PATH] = {};
    read_user_path(oldname, oldpath, &flags, FW_OBS_F_PATH_TRUNCATED, FW_OBS_F_PATH_READ_ERROR);

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    char comm[TASK_COMM_LEN];
    __u64 start_time;
    proc_identity(task, comm, &start_time);

    {
        __u32 ppid = BPF_CORE_READ(task, real_parent, tgid);
        __u8 id = (oldname[0] || newname[0]) ? FW_ID_PATH_ONLY : FW_ID_UNKNOWN;
        emit_observation(FW_OBS_RENAME, pid, start_time, uid, ppid, comm,
                          id, 0, 0, flags, 0, 0, oldname, newname);
    }

    return 0;
}

// --- Hook 2: renameat2 -------------------------------------------------------

/* Same rules as handle_rename. */
SEC("tp/syscalls/sys_enter_renameat2")
int handle_renameat2(struct trace_event_raw_sys_enter *ctx)
{
    __u32 cfg_key = 0;
    struct fw_config *cfg = bpf_map_lookup_elem(&global_config, &cfg_key);
    if (!cfg || !cfg->enabled) return 0;

    __u32 uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    /* All UIDs are observed, including root. */

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;

    /* Observer self-exclusion: never observe this daemon's own activity. */
    __u32 self_key = 0;
    __u32 *self_pid = bpf_map_lookup_elem(&self_pid_map, &self_key);
    if (!self_pid || *self_pid == pid) return 0;

    __u32 flags = 0;
    const char *newpath = (const char *)ctx->args[3];
    char newname[MAX_PATH] = {};
    read_user_path(newname, newpath, &flags, FW_OBS_F_PATH2_TRUNCATED, FW_OBS_F_PATH2_READ_ERROR);

    const char *oldpath2 = (const char *)ctx->args[1];
    char oldname2[MAX_PATH] = {};
    read_user_path(oldname2, oldpath2, &flags, FW_OBS_F_PATH_TRUNCATED, FW_OBS_F_PATH_READ_ERROR);

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    char comm[TASK_COMM_LEN];
    __u64 start_time;
    proc_identity(task, comm, &start_time);

    {
        __u32 ppid = BPF_CORE_READ(task, real_parent, tgid);
        __u8 id = (oldname2[0] || newname[0]) ? FW_ID_PATH_ONLY : FW_ID_UNKNOWN;
        emit_observation(FW_OBS_RENAME, pid, start_time, uid, ppid, comm,
                          id, 0, 0, flags, 0, 0, oldname2, newname);
    }

    return 0;
}

// --- Hook 3a: unlink (Python os.unlink uses SYS_unlink, not unlinkat) ----------
SEC("tp/syscalls/sys_enter_unlink")
int handle_unlink(struct trace_event_raw_sys_enter *ctx)
{
    __u32 cfg_key = 0;
    struct fw_config *cfg = bpf_map_lookup_elem(&global_config, &cfg_key);
    if (!cfg || !cfg->enabled) return 0;

    __u32 uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    /* All UIDs are observed, including root. */

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;

    /* Observer self-exclusion: never observe this daemon's own activity. */
    __u32 self_key = 0;
    __u32 *self_pid = bpf_map_lookup_elem(&self_pid_map, &self_key);
    if (!self_pid || *self_pid == pid) return 0;

    /* unlink(pathname) - pathname is args[0] (unlike unlinkat's args[1]).
     * Emitted for every call; an unreadable path is left empty and flagged. */
    __u32 flags = 0;
    const char *pathname = (const char *)ctx->args[0];
    char fname[MAX_PATH] = {};
    read_user_path(fname, pathname, &flags, FW_OBS_F_PATH_TRUNCATED, FW_OBS_F_PATH_READ_ERROR);

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();

    {
        char obs_comm[TASK_COMM_LEN];
        __u64 start_time;
        proc_identity(task, obs_comm, &start_time);
        __u32 ppid = BPF_CORE_READ(task, real_parent, tgid);
        __u8 id = fname[0] ? FW_ID_PATH_ONLY : FW_ID_UNKNOWN;
        emit_observation(FW_OBS_UNLINK, pid, start_time, uid, ppid,
                          obs_comm, id, 0, 0, flags, 0, 0, fname, NULL);
    }

    return 0;
}

// --- Hook 3: unlinkat --------------------------------------------------------

SEC("tp/syscalls/sys_enter_unlinkat")
int handle_unlinkat(struct trace_event_raw_sys_enter *ctx)
{
    __u32 cfg_key = 0;
    struct fw_config *cfg = bpf_map_lookup_elem(&global_config, &cfg_key);
    if (!cfg || !cfg->enabled) return 0;

    __u32 uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    /* All UIDs are observed, including root. */

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;

    /* Observer self-exclusion: never observe this daemon's own activity. */
    __u32 self_key = 0;
    __u32 *self_pid = bpf_map_lookup_elem(&self_pid_map, &self_key);
    if (!self_pid || *self_pid == pid) return 0;

    /* Emitted for every call; an unreadable path is left empty and flagged. */
    __u32 flags = 0;
    const char *pathname = (const char *)ctx->args[1];
    char fname[MAX_PATH] = {};
    read_user_path(fname, pathname, &flags, FW_OBS_F_PATH_TRUNCATED, FW_OBS_F_PATH_READ_ERROR);

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();

    {
        char obs_comm[TASK_COMM_LEN];
        __u64 start_time;
        proc_identity(task, obs_comm, &start_time);
        __u32 ppid = BPF_CORE_READ(task, real_parent, tgid);
        __u8 id = fname[0] ? FW_ID_PATH_ONLY : FW_ID_UNKNOWN;
        emit_observation(FW_OBS_UNLINK, pid, start_time, uid, ppid,
                          obs_comm, id, 0, 0, flags, 0, 0, fname, NULL);
    }

    return 0;
}

// --- Hook 4: write - byte-diversity sample -----------------------------------

/*
 * handle_write is attached to the sys_enter_write tracepoint. At syscall
 * entry it reads min(count, ENTROPY_SAMPLE_SIZE) bytes of the user buffer
 * with bpf_probe_read_user. If that read fails, the event is still emitted,
 * with FW_OBS_F_SAMPLE_UNREAD set and no score. Writes shorter than 64 bytes
 * are not observed. Identity is the fd's inode, or unknown if the fd does
 * not resolve.
 */
SEC("tp/syscalls/sys_enter_write")
int handle_write(struct trace_event_raw_sys_enter *ctx)
{
    __u32 cfg_key = 0;
    struct fw_config *cfg = bpf_map_lookup_elem(&global_config, &cfg_key);
    if (!cfg || !cfg->enabled) return 0;

    /* sys_enter_write(fd, buf, count) - tracepoint args, same convention as
     * sys_enter_read/rename/unlink. */
    __u32 fd            = (__u32)ctx->args[0];
    const void *user_buf = (const void *)ctx->args[1];
    size_t count        = (size_t)ctx->args[2];

    if (count < 64) return 0;

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;
    __u32 uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;

    /* Observer self-exclusion: never observe the daemon's own writes
     * (prevents observation -> write() -> observation feedback). Fail-closed:
     * if the lookup ever fails, do not observe rather than risk the loop. */
    __u32 self_key = 0;
    __u32 *self_pid = bpf_map_lookup_elem(&self_pid_map, &self_key);
    if (!self_pid || *self_pid == pid) return 0;

    __u32 flags = 0;
    __u32 entropy = write_sample_score(user_buf, count, &flags);

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    char comm[TASK_COMM_LEN];
    __u64 start_time;
    proc_identity(task, comm, &start_time);

    __u64 w_ino = 0, w_dev = 0;
    __u8 w_id = fd_to_inode_dev(task, fd, &w_ino, &w_dev) ? FW_ID_INODE : FW_ID_UNKNOWN;

    {
        __u32 ppid = BPF_CORE_READ(task, real_parent, tgid);
        emit_observation(FW_OBS_WRITE, pid, start_time, uid, ppid, comm,
                          w_id, w_ino, (__u32)w_dev, flags,
                          (__u64)count, entropy, NULL, NULL);
    }

    return 0;
}


/* --- writev hook ---------------------------------------------------------- */
SEC("tp/syscalls/sys_enter_writev")
int handle_writev(struct trace_event_raw_sys_enter *ctx)
{
    __u32 cfg_key = 0;
    struct fw_config *cfg = bpf_map_lookup_elem(&global_config, &cfg_key);
    if (!cfg || !cfg->enabled) return 0;

    /* sys_enter_writev(fd, vec, vlen) -- observes the first iovec only:
     * count is iov[0].iov_len and the sample is read from iov[0].iov_base.
     * If iov[0] itself cannot be read, its length and buffer are unknown and
     * no event is emitted; no other iovec is ever used in its place. */
    __u32 fd = (__u32)ctx->args[0];
    const struct iovec *iov_user = (const struct iovec *)ctx->args[1];
    if (!iov_user) return 0;

    struct iovec iov;
    if (bpf_probe_read_user(&iov, sizeof(iov), iov_user) != 0) return 0;

    size_t count = iov.iov_len;
    const void *user_buf = iov.iov_base;
    if (count < 64) return 0;

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;
    __u32 uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;

    /* Observer self-exclusion: never observe the daemon's own writes
     * (prevents observation -> write() -> observation feedback). Fail-closed:
     * if the lookup ever fails, do not observe rather than risk the loop. */
    __u32 self_key = 0;
    __u32 *self_pid = bpf_map_lookup_elem(&self_pid_map, &self_key);
    if (!self_pid || *self_pid == pid) return 0;

    __u32 flags = 0;
    __u32 entropy = write_sample_score(user_buf, count, &flags);

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    char comm[TASK_COMM_LEN];
    __u64 start_time;
    proc_identity(task, comm, &start_time);

    __u64 w_ino = 0, w_dev = 0;
    __u8 w_id = fd_to_inode_dev(task, fd, &w_ino, &w_dev) ? FW_ID_INODE : FW_ID_UNKNOWN;

    {
        __u32 ppid = BPF_CORE_READ(task, real_parent, tgid);
        emit_observation(FW_OBS_WRITE, pid, start_time, uid, ppid, comm,
                          w_id, w_ino, (__u32)w_dev, flags,
                          (__u64)count, entropy, NULL, NULL);
    }

    return 0;
}

/* --- pwrite64 hook -------------------------------------------------------- */
SEC("tp/syscalls/sys_enter_pwrite64")
int handle_pwrite64(struct trace_event_raw_sys_enter *ctx)
{
    __u32 cfg_key = 0;
    struct fw_config *cfg = bpf_map_lookup_elem(&global_config, &cfg_key);
    if (!cfg || !cfg->enabled) return 0;

    /* sys_enter_pwrite64(fd, buf, count, pos) -- pos is not part of the
     * public observation contract (emit_observation has no position
     * field); observation-only, matches handle_write. */
    __u32 fd             = (__u32)ctx->args[0];
    const void *user_buf = (const void *)ctx->args[1];
    size_t count         = (size_t)ctx->args[2];
    if (count < 64) return 0;

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;
    __u32 uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;

    /* Observer self-exclusion: never observe the daemon's own writes
     * (prevents observation -> write() -> observation feedback). Fail-closed:
     * if the lookup ever fails, do not observe rather than risk the loop. */
    __u32 self_key = 0;
    __u32 *self_pid = bpf_map_lookup_elem(&self_pid_map, &self_key);
    if (!self_pid || *self_pid == pid) return 0;

    __u32 flags = 0;
    __u32 entropy = write_sample_score(user_buf, count, &flags);

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    char comm[TASK_COMM_LEN];
    __u64 start_time;
    proc_identity(task, comm, &start_time);

    __u64 w_ino = 0, w_dev = 0;
    __u8 w_id = fd_to_inode_dev(task, fd, &w_ino, &w_dev) ? FW_ID_INODE : FW_ID_UNKNOWN;

    {
        __u32 ppid = BPF_CORE_READ(task, real_parent, tgid);
        emit_observation(FW_OBS_WRITE, pid, start_time, uid, ppid, comm,
                          w_id, w_ino, (__u32)w_dev, flags,
                          (__u64)count, entropy, NULL, NULL);
    }

    return 0;
}

SEC("tp/syscalls/sys_enter_openat")
int handle_openat(struct trace_event_raw_sys_enter *ctx)
{
    __u32 cfg_key = 0;
    struct fw_config *cfg = bpf_map_lookup_elem(&global_config, &cfg_key);
    if (!cfg || !cfg->enabled) return 0;

    __u32 uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    /* All UIDs are observed, including root. */

    int flags = (int)ctx->args[2];
    if (!(flags & 0x40)) return 0;  // O_CREAT only

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;

    /* Observer self-exclusion: never observe this daemon's own activity. */
    __u32 self_key = 0;
    __u32 *self_pid = bpf_map_lookup_elem(&self_pid_map, &self_key);
    if (!self_pid || *self_pid == pid) return 0;

    __u32 obs_flags = 0;
    const char *pathname = (const char *)ctx->args[1];
    char fname[MAX_PATH] = {};
    read_user_path(fname, pathname, &obs_flags, FW_OBS_F_PATH_TRUNCATED, FW_OBS_F_PATH_READ_ERROR);

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    char comm[TASK_COMM_LEN];
    __u64 start_time;
    proc_identity(task, comm, &start_time);

    /* CREATE observes the INTENT to create - the syscall was entered with
     * O_CREAT set - not a confirmed, successful creation. At sys_enter the
     * outcome is unknown: the call may still fail, or O_CREAT may simply
     * reopen an already-existing file. No filename-pattern filtering gates
     * this event - only the filters above (cfg->enabled, O_CREAT,
     * self-exclusion) do; an unreadable path is left empty and flagged.
     * CREATE identifies the file by path - no inode is exposed at this
     * syscall entry point. */
    {
        __u32 ppid = BPF_CORE_READ(task, real_parent, tgid);
        __u8 id = fname[0] ? FW_ID_PATH_ONLY : FW_ID_UNKNOWN;
        emit_observation(FW_OBS_CREATE, pid, start_time, uid, ppid, comm,
                          id, 0, 0, obs_flags, 0, 0, fname, NULL);
    }

    return 0;
}


// --- Hook 6: read - observation of file read (FW_OBS_READ) -----------------

SEC("tp/syscalls/sys_enter_read")
int handle_read(struct trace_event_raw_sys_enter *ctx)
{
    __u32 cfg_key = 0;
    struct fw_config *cfg = bpf_map_lookup_elem(&global_config, &cfg_key);
    if (!cfg || !cfg->enabled) return 0;

    __u32 uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    /* All UIDs are observed, including root. */

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;

    /* Self-exclusion: do not observe this observer's own activity. */
    __u32 self_key = 0;
    __u32 *self_pid = bpf_map_lookup_elem(&self_pid_map, &self_key);
    if (!self_pid || *self_pid == pid) return 0;

    __u32 fd    = (__u32)ctx->args[0];
    __u64 count = (__u64)ctx->args[2];

    /* Skip stdin/stdout/stderr and trivially small reads */
    if (fd < 3 || count < 64) return 0;

    struct task_struct *t = (struct task_struct *)bpf_get_current_task();
    __u64 ino = 0, dev = 0;
    if (!fd_to_inode_dev(t, fd, &ino, &dev)) return 0;   /* missing beats wrong identity */

    /* Identity is always inode here - the hook already returned above
     * (fd_to_inode_dev failure) if it could not resolve one. bytes is the
     * REQUESTED read size from syscall entry, not actual bytes read. */
    {
        char comm[TASK_COMM_LEN];
        __u64 start_time;
        proc_identity(t, comm, &start_time);
        __u32 ppid = BPF_CORE_READ(t, real_parent, tgid);
        emit_observation(FW_OBS_READ, pid, start_time, uid, ppid, comm,
                          FW_ID_INODE, ino, (__u32)dev, 0, count, 0, NULL, NULL);
    }

    return 0;
}

// --- Hook 7: sys_enter_mmap - records shared writable mappings ---------------

SEC("tp/syscalls/sys_enter_mmap")
int handle_mmap(struct trace_event_raw_sys_enter *ctx)
{
    __u32 cfg_key = 0;
    struct fw_config *cfg = bpf_map_lookup_elem(&global_config, &cfg_key);
    if (!cfg || !cfg->enabled) return 0;

    /* handle_mmap (sys_enter_mmap) never passes uid to emit_observation
     * itself - this hook only prepares mmap_pending; handle_mmap_ret, at
     * sys_exit_mmap, independently reads its own uid for the actual event.
     * All UIDs are observed here too. */
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;

    /* Observer self-exclusion: never observe this daemon's own activity. */
    __u32 self_key = 0;
    __u32 *self_pid = bpf_map_lookup_elem(&self_pid_map, &self_key);
    if (!self_pid || *self_pid == pid) return 0;

    /* mmap(addr, length, prot, flags, fd, offset) */
    __u64 len   = (__u64)ctx->args[1];
    __u32 prot  = (__u32)ctx->args[2];
    __u32 flags = (__u32)ctx->args[3];
    __s32 fd    = (__s32)ctx->args[4];

    /* MAP_SHARED=0x01, PROT_WRITE=0x02: only shared writable mappings;
     * MAP_ANONYMOUS=0x20 mappings are skipped (the fd argument is ignored by
     * the kernel for them); fds 0-2 are skipped. */
    if (!(flags & 0x01) || !(prot & 0x02)) return 0;
    if (flags & 0x20) return 0;
    if (fd < 3) return 0;

    /* Resolve backing file identity from fd with fd_to_inode_dev(); on any
     * failure the mapping is still tracked, with has_identity = 0, so its
     * MMAP/MSYNC/MUNMAP observations carry identity unknown. */
    struct mmap_info info = {};
    info.len = len;
    {
        struct task_struct *t = (struct task_struct *)bpf_get_current_task();
        __u64 ino = 0, dev = 0;
        if (fd_to_inode_dev(t, (__u32)fd, &ino, &dev)) {
            info.ino = ino;
            info.dev = dev;
            info.has_identity = 1;
        }
    }

    /* Store keyed by pid_tgid; sys_exit_mmap will add the real addr */
    bpf_map_update_elem(&mmap_pending, &pid_tgid, &info, BPF_ANY);
    return 0;
}

// --- Hook 8: sys_exit_mmap - records the real address of the mapping --------

SEC("tp/syscalls/sys_exit_mmap")
int handle_mmap_ret(struct trace_event_raw_sys_exit *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;

    struct mmap_info *pending = bpf_map_lookup_elem(&mmap_pending, &pid_tgid);
    if (!pending) return 0;

    struct mmap_info info = *pending;
    bpf_map_delete_elem(&mmap_pending, &pid_tgid);

    /* ret < 0 means mmap() failed - ignore */
    long addr = ctx->ret;
    if (addr < 0) return 0;

    struct mmap_key mk = {};
    mk.pid  = pid;
    mk.addr = (__u64)addr;
    bpf_map_update_elem(&mmap_track, &mk, &info, BPF_ANY);

    /* Emitted here, not at mmap-enter - this is where success and the
     * real address are known. Identity is the inode resolved by handle_mmap,
     * or unknown when it did not resolve (sys_exit_mmap exposes no path). */
    {
        struct task_struct *task = (struct task_struct *)bpf_get_current_task();
        char comm[TASK_COMM_LEN];
        __u64 proc_start_time;
        proc_identity(task, comm, &proc_start_time);
        __u32 ppid = BPF_CORE_READ(task, real_parent, tgid);
        __u32 uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
        __u8 identity_kind = info.has_identity ? FW_ID_INODE : FW_ID_UNKNOWN;
        emit_observation(FW_OBS_MMAP, pid, proc_start_time, uid, ppid, comm,
                          identity_kind, info.ino, (__u32)info.dev, 0,
                          info.len, 0, NULL, NULL);
    }

    return 0;
}

// --- Hook 9: sys_enter_msync - observes a flush of a tracked mapping --------

SEC("tp/syscalls/sys_enter_msync")
int handle_msync(struct trace_event_raw_sys_enter *ctx)
{
    __u32 cfg_key = 0;
    struct fw_config *cfg = bpf_map_lookup_elem(&global_config, &cfg_key);
    if (!cfg || !cfg->enabled) return 0;

    __u32 uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    /* All UIDs are observed, including root. */

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;

    /* Observer self-exclusion: never observe this daemon's own activity. */
    __u32 self_key = 0;
    __u32 *self_pid = bpf_map_lookup_elem(&self_pid_map, &self_key);
    if (!self_pid || *self_pid == pid) return 0;

    /* msync(addr, length, flags) */
    __u64 addr = (__u64)ctx->args[0];

    struct mmap_key mk = {};
    mk.pid  = pid;
    mk.addr = addr;
    struct mmap_info *tracked = bpf_map_lookup_elem(&mmap_track, &mk);
    if (!tracked) return 0;

    /* This hook only READS mmap_track - it never removes the entry.
     * handle_mmap_ret is the sole writer; handle_munmap_ret is the sole
     * remover, after a successful munmap of the tracked start address.
     * A process that exits without ever calling munmap leaves its entry
     * here until the LRU evicts it. */
    __u64 mm_ino = tracked->ino;
    __u64 mm_dev = tracked->dev;
    __u64 mm_len = tracked->len;
    __u8  mm_id  = tracked->has_identity ? FW_ID_INODE : FW_ID_UNKNOWN;


    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    char comm[TASK_COMM_LEN];
    __u64 start_time;
    proc_identity(task, comm, &start_time);

    /* Emission is gated exactly by the checks above (cfg->enabled,
     * self-exclusion, and a tracked MAP_SHARED|PROT_WRITE mapping for
     * this (pid, addr)). */
    {
        __u32 ppid = BPF_CORE_READ(task, real_parent, tgid);
        emit_observation(FW_OBS_MSYNC, pid, start_time, uid, ppid, comm,
                          mm_id, mm_ino, (__u32)mm_dev, 0, mm_len, 0, NULL, NULL);
    }

    return 0;
}

// --- Hook 10: sys_enter_munmap - remembers the munmap call ------------------

/* At entry nothing is emitted and mmap_track is not read or changed: the
 * call may still fail (for example munmap(addr, 0) returns EINVAL). The
 * call's addr and len are kept in munmap_pending for handle_munmap_ret,
 * which checks the result and the tracked mapping. */
SEC("tp/syscalls/sys_enter_munmap")
int handle_munmap(struct trace_event_raw_sys_enter *ctx)
{
    __u32 cfg_key = 0;
    struct fw_config *cfg = bpf_map_lookup_elem(&global_config, &cfg_key);
    if (!cfg || !cfg->enabled) return 0;

    /* All UIDs are observed, including root. */

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;

    /* Observer self-exclusion: never observe this daemon's own activity. */
    __u32 self_key = 0;
    __u32 *self_pid = bpf_map_lookup_elem(&self_pid_map, &self_key);
    if (!self_pid || *self_pid == pid) return 0;

    /* munmap(addr, len) */
    struct munmap_args args = {};
    args.addr = (__u64)ctx->args[0];
    args.len  = (__u64)ctx->args[1];

    bpf_map_update_elem(&munmap_pending, &pid_tgid, &args, BPF_ANY);
    return 0;
}

// --- Hook 11: sys_exit_munmap - observes a successful unmap -----------------

/* MUNMAP is a fact: emitted only when munmap returned 0 and (pid, addr) is
 * still a tracked mapping start. bytes is the len of this call, identity is
 * the tracked mapping's. The whole mmap_track entry is then removed, even
 * when len covered only part of the mapping. On failure nothing is emitted
 * and the entry is kept. */
SEC("tp/syscalls/sys_exit_munmap")
int handle_munmap_ret(struct trace_event_raw_sys_exit *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;

    struct munmap_args *pending = bpf_map_lookup_elem(&munmap_pending, &pid_tgid);
    if (!pending) return 0;

    struct munmap_args args = *pending;
    bpf_map_delete_elem(&munmap_pending, &pid_tgid);

    if (ctx->ret != 0) return 0;

    struct mmap_key mk = {};
    mk.pid  = pid;
    mk.addr = args.addr;
    struct mmap_info *tracked = bpf_map_lookup_elem(&mmap_track, &mk);
    if (!tracked) return 0;

    __u64 mm_ino = tracked->ino;
    __u64 mm_dev = tracked->dev;
    __u8  mm_id  = tracked->has_identity ? FW_ID_INODE : FW_ID_UNKNOWN;

    {
        struct task_struct *task = (struct task_struct *)bpf_get_current_task();
        char comm[TASK_COMM_LEN];
        __u64 start_time;
        proc_identity(task, comm, &start_time);
        __u32 ppid = BPF_CORE_READ(task, real_parent, tgid);
        __u32 uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
        emit_observation(FW_OBS_MUNMAP, pid, start_time, uid, ppid, comm,
                          mm_id, mm_ino, (__u32)mm_dev, 0, args.len, 0, NULL, NULL);
    }

    bpf_map_delete_elem(&mmap_track, &mk);
    return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
