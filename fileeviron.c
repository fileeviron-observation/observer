// SPDX-FileCopyrightText: 2026 Vladimir Lazov
// SPDX-License-Identifier: Apache-2.0
#define _GNU_SOURCE    /* O_PATH */
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <stddef.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <getopt.h>
#include <stdint.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/file.h>
#include <sys/prctl.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "fileeviron.skel.h"

#define VERSION "0.1.0-preview"

/* --- Output location and limits ---------------------------------------------
 * The output path is fixed; the daemon takes no arguments that change it.
 * The data directory must be root:root 0700 and the file root:root 0600.
 * FWO_TEST_BUILD (never set by the Makefile) lets an offline test build
 * substitute the chain root, the expected owner and the size limits; a
 * production build always uses the values below. */
#define FWO_DATA_DIR_NAME   "fileeviron-observation"
#define FWO_OUTPUT_NAME     "observations.jsonl"

#ifdef FWO_TEST_BUILD
#  define FWO_CHAIN_ROOT        FWO_TEST_CHAIN_ROOT
#  define FWO_OWNER_UID         ((uid_t)(FWO_TEST_OWNER_UID))
#  define FWO_MAX_OUTPUT_BYTES  ((uint64_t)(FWO_TEST_MAX_OUTPUT_BYTES))
#  define FWO_MIN_FREE_BYTES    ((uint64_t)(FWO_TEST_MIN_FREE_BYTES))
#else
#  define FWO_CHAIN_ROOT        "/"
#  define FWO_OWNER_UID         ((uid_t)0)
#  define FWO_MAX_OUTPUT_BYTES  ((uint64_t)4294967296ULL)  /* 4 GiB */
#  define FWO_MIN_FREE_BYTES    ((uint64_t)536870912ULL)   /* 512 MiB */
_Static_assert(FWO_MAX_OUTPUT_BYTES == 4294967296ULL, "MAX_OUTPUT_BYTES must be 4 GiB");
_Static_assert(FWO_MIN_FREE_BYTES == 536870912ULL, "MIN_FREE_BYTES must be 512 MiB");
#endif

/* Directories between FWO_CHAIN_ROOT and the data directory, one component
 * each: /var/lib/fileeviron-observation. */
static const char *const fwo_chain_components[] = { "var", "lib" };
#define FWO_DATA_DIR    "/var/lib/" FWO_DATA_DIR_NAME
#define FWO_OUTPUT_PATH FWO_DATA_DIR "/" FWO_OUTPUT_NAME

/* Periodic check: free space and the kernel drop counter are re-read in the
 * main loop after ring_buffer__poll() returns, at most once every
 * FWO_PERIODIC_CHECK_SEC seconds. A poll returns only after it has processed
 * the records available, so the check can be delayed while record processing
 * keeps the loop busy. Separately, free space is checked after every
 * FWO_SPACE_CHECK_BYTES written, and the output-size limit for every line
 * (write_line()). */
#define FWO_PERIODIC_CHECK_SEC  10
#define FWO_SPACE_CHECK_BYTES   (1024u * 1024u)

/* Exit codes. */
#define FWO_EXIT_OK            0
#define FWO_EXIT_FAILURE       1   /* refusal at startup, or runtime failure */
#define FWO_EXIT_DROPPED       3   /* finished, but the kernel dropped observations */
#define FWO_EXIT_WRITE_ERROR   4   /* writing the output file failed */
#define FWO_EXIT_LIMIT         5   /* output size limit or free-space minimum reached */

/* Room kept below MAX_OUTPUT_BYTES for the closing service records
 * (LIMIT_REACHED, the last DROPPED, STOPPED): observations and periodic
 * service records stop FWO_SERVICE_RESERVE_BYTES before the limit. */
#define FWO_SERVICE_RESERVE_BYTES  4096u
/* Upper bound for the STARTED line (about 100 bytes); the startup check
 * requires this much room before the reserve. */
#define FWO_STARTED_MAX_BYTES      256u

/* Userspace mirror of struct fw_observation in fileeviron.bpf.c. Field order
 * and types must match byte-for-byte: this struct is cast directly onto the
 * raw ringbuf record. See fileeviron.bpf.c for the field semantics
 * (entropy_sample_score approximation, READ/WRITEV bytes caveats,
 * identity kinds, flags). */
struct fw_observation {
    __u32 schema_version;
    __u64 ts_ns;
    __u32 pid;
    __u64 proc_start_time;
    __u32 uid;
    __u32 ppid;
    char  comm[16];
    __u32 action;
    __u8  identity_kind;
    __u64 ino;
    __u32 dev;
    __u64 bytes;
    __u32 entropy_sample_score;
    char  path[128];
    char  path2[128];
    __u64 flags;
};

/* identity_kind values and flag bits, as set by fileeviron.bpf.c. */
#define FW_ID_PATH_ONLY  0
#define FW_ID_INODE      1
#define FW_ID_UNKNOWN    2

#define FW_OBS_F_PATH_TRUNCATED    (1u << 0)
#define FW_OBS_F_PATH_READ_ERROR   (1u << 1)
#define FW_OBS_F_PATH2_TRUNCATED   (1u << 2)
#define FW_OBS_F_PATH2_READ_ERROR  (1u << 3)
#define FW_OBS_F_SAMPLE_UNREAD     (1u << 4)

_Static_assert(sizeof(struct fw_observation) == 360, "fw_observation size must be 360");
_Static_assert(offsetof(struct fw_observation, schema_version) == 0, "offset schema_version");
_Static_assert(offsetof(struct fw_observation, ts_ns) == 8, "offset ts_ns");
_Static_assert(offsetof(struct fw_observation, pid) == 16, "offset pid");
_Static_assert(offsetof(struct fw_observation, proc_start_time) == 24, "offset proc_start_time");
_Static_assert(offsetof(struct fw_observation, uid) == 32, "offset uid");
_Static_assert(offsetof(struct fw_observation, ppid) == 36, "offset ppid");
_Static_assert(offsetof(struct fw_observation, comm) == 40, "offset comm");
_Static_assert(offsetof(struct fw_observation, action) == 56, "offset action");
_Static_assert(offsetof(struct fw_observation, identity_kind) == 60, "offset identity_kind");
_Static_assert(offsetof(struct fw_observation, ino) == 64, "offset ino");
_Static_assert(offsetof(struct fw_observation, dev) == 72, "offset dev");
_Static_assert(offsetof(struct fw_observation, bytes) == 80, "offset bytes");
_Static_assert(offsetof(struct fw_observation, entropy_sample_score) == 88, "offset entropy_sample_score");
_Static_assert(offsetof(struct fw_observation, path) == 92, "offset path");
_Static_assert(offsetof(struct fw_observation, path2) == 220, "offset path2");
_Static_assert(offsetof(struct fw_observation, flags) == 352, "offset flags");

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

static const char *fw_obs_action_str(__u32 action)
{
    switch (action) {
        case FW_OBS_CREATE: return "CREATE";
        case FW_OBS_READ:   return "READ";
        case FW_OBS_WRITE:  return "WRITE";
        case FW_OBS_RENAME: return "RENAME";
        case FW_OBS_UNLINK: return "UNLINK";
        case FW_OBS_MMAP:   return "MMAP";
        case FW_OBS_MUNMAP: return "MUNMAP";
        case FW_OBS_MSYNC:  return "MSYNC";
        default:            return "UNKNOWN";
    }
}

/* Must match fileeviron.bpf.c field-for-field (two independent definitions,
 * not a shared header). */
struct fw_config {
    __u32 enabled;
    __u32 dry_run;
};

static volatile sig_atomic_t running = 1;
static struct bpf_object *obj = NULL;

static FILE *g_obs_fp = NULL;   /* the output file, FWO_OUTPUT_PATH */

/* event_id of the next JSONL line of this run: STARTED gets 0, and every
 * following line of the run - observation or service record - gets the next
 * number. Consumed only when a line is written. Only ever touched from the
 * main thread (the single ring_buffer__poll() consumer). */
static uint64_t g_obs_event_id = 0;

/* Set once a write to the output file has failed: from then on nothing,
 * including service records, is written. */
static int g_write_failed = 0;

/* Loss accounting for the DROPPED / STOPPED service records. dropped_* are
 * failed ringbuf reservations (obs_rsv_fail); invalid_* are ringbuf records
 * of the wrong size, discarded by handle_observation(). *_reported is the
 * total at the last service record. */
static uint64_t g_dropped_total = 0;
static uint64_t g_dropped_reported = 0;
static uint64_t g_invalid_total = 0;
static uint64_t g_invalid_reported = 0;

/* Output accounting for the size limit and the free-space checks. */
static uint64_t g_out_bytes = 0;               /* current size of the output file */
static uint64_t g_bytes_since_space_check = 0;
static uint64_t g_max_output_bytes = FWO_MAX_OUTPUT_BYTES;
static uint64_t g_min_free_bytes = FWO_MIN_FREE_BYTES;

/* First fatal runtime condition: exit code and the final [ERROR] line. Once
 * set, no more observations are written; the closing service records
 * (LIMIT_REACHED, DROPPED, STOPPED) still are, unless a write has failed. */
static int  g_fatal_code = 0;
static char g_fatal_msg[512];

// --- Helpers -----------------------------------------------------------------

static void sig_handler(int sig) { (void)sig; running = 0; }

static void set_fatal(int code, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void set_fatal(int code, const char *fmt, ...)
{
    if (g_fatal_code)
        return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(g_fatal_msg, sizeof(g_fatal_msg), fmt, ap);
    va_end(ap);
    g_fatal_code = code;
}

/* Single-instance guard. A non-blocking exclusive flock() on a public lock
 * file, held for the whole life of the process: the fd is never closed, the
 * kernel releases the lock when the process exits, however it exits. The
 * file is never deleted - the lock matters, not the file. After the lock is
 * taken, the open fd and the path must name the same root-owned regular file
 * with mode 0600 and one link; anything else is a refusal, never repaired.
 * Protects only against another instance that uses the same lock file. */
#define FWO_LOCK_PATH "/run/fileeviron-observation.lock"
static int g_lock_fd = -1;

static int acquire_instance_lock(void)
{
    int fd = open(FWO_LOCK_PATH, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        fprintf(stderr, "[ERROR] cannot open lock file %s: %s\n",
                FWO_LOCK_PATH, strerror(errno));
        return -1;
    }
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        if (errno == EWOULDBLOCK)
            fprintf(stderr, "[ERROR] another FileEviron Observation instance is running (%s is locked)\n",
                    FWO_LOCK_PATH);
        else
            fprintf(stderr, "[ERROR] cannot lock %s: %s\n", FWO_LOCK_PATH, strerror(errno));
        close(fd);
        return -1;
    }
    struct stat fst, lst;
    if (fstat(fd, &fst) != 0 || lstat(FWO_LOCK_PATH, &lst) != 0) {
        fprintf(stderr, "[ERROR] cannot stat lock file %s: %s\n", FWO_LOCK_PATH, strerror(errno));
        close(fd);
        return -1;
    }
    if (fst.st_dev != lst.st_dev || fst.st_ino != lst.st_ino ||
        !S_ISREG(fst.st_mode) || !S_ISREG(lst.st_mode) ||
        fst.st_uid != FWO_OWNER_UID || (fst.st_mode & 07777) != 0600 ||
        fst.st_nlink != 1) {
        fprintf(stderr, "[ERROR] lock file %s is not the expected root-owned regular file "
                "(mode 0600, one link, same inode as the path); refusing to start\n",
                FWO_LOCK_PATH);
        close(fd);
        return -1;
    }
    g_lock_fd = fd;
    return 0;
}

/* The daemon must run in the initial PID namespace (the BPF hooks compare
 * the observer's own PID, as seen in the initial namespace, for
 * self-exclusion) and in the same mount namespace as PID 1 (the lock file
 * and the output path must be the host's). 0xEFFFFFFC is the kernel's
 * PROC_PID_INIT_INO: the inode number of the initial PID namespace, which
 * this check relies on. */
#define FWO_PROC_PID_INIT_INO 0xEFFFFFFCUL

static int check_namespaces(void)
{
    struct stat st;
    if (stat("/proc/self/ns/pid", &st) != 0) {
        fprintf(stderr, "[ERROR] cannot stat /proc/self/ns/pid: %s; the daemon must run in the "
                "initial PID namespace\n", strerror(errno));
        return -1;
    }
    if ((unsigned long)st.st_ino != FWO_PROC_PID_INIT_INO) {
        fprintf(stderr, "[ERROR] not in the initial PID namespace (pid ns inode %lu); the daemon "
                "must run in the initial PID namespace\n", (unsigned long)st.st_ino);
        return -1;
    }
    struct stat self_mnt, init_mnt;
    if (stat("/proc/self/ns/mnt", &self_mnt) != 0) {
        fprintf(stderr, "[ERROR] cannot stat /proc/self/ns/mnt: %s; the daemon must run in the "
                "mount namespace of PID 1\n", strerror(errno));
        return -1;
    }
    if (stat("/proc/1/ns/mnt", &init_mnt) != 0) {
        fprintf(stderr, "[ERROR] cannot stat /proc/1/ns/mnt: %s; the daemon must run in the "
                "mount namespace of PID 1\n", strerror(errno));
        return -1;
    }
    if (self_mnt.st_dev != init_mnt.st_dev || self_mnt.st_ino != init_mnt.st_ino) {
        fprintf(stderr, "[ERROR] not in the mount namespace of PID 1; the daemon must run in the "
                "mount namespace of PID 1\n");
        return -1;
    }
    return 0;
}

// --- Output file -------------------------------------------------------------

/* A directory on the way to the data directory: a directory, not a link
 * (guaranteed by O_NOFOLLOW at open), owned by root, not writable by group
 * or others. */
static int check_chain_dir(int fd, const char *what)
{
    struct stat st;
    if (fstat(fd, &st) != 0) {
        fprintf(stderr, "[ERROR] cannot stat %s: %s\n", what, strerror(errno));
        return -1;
    }
    if (!S_ISDIR(st.st_mode) || st.st_uid != FWO_OWNER_UID || (st.st_mode & (S_IWGRP | S_IWOTH))) {
        fprintf(stderr, "[ERROR] unsafe directory %s: must be a root-owned directory not "
                "writable by group or others (uid %u, mode %04o)\n",
                what, (unsigned)st.st_uid, (unsigned)(st.st_mode & 07777));
        return -1;
    }
    return 0;
}

/* Opens the output file without following any symbolic link on the way:
 * the chain root and every component below it are opened one at a time with
 * O_NOFOLLOW and checked with fstat. The data directory is created (0700)
 * if missing and must then be exactly root 0700; the file is created 0600 if
 * missing and must then be a root-owned regular file, mode 0600, one link.
 * O_NONBLOCK makes a FIFO without a reader fail with ENXIO instead of
 * blocking; it is cleared before fdopen. Returns 0 and sets g_obs_fp and
 * g_out_bytes, or prints [ERROR] and returns -1 with nothing left open. */
static int open_output(void)
{
    int dfd = open(FWO_CHAIN_ROOT, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) {
        fprintf(stderr, "[ERROR] cannot open %s: %s\n", FWO_CHAIN_ROOT, strerror(errno));
        return -1;
    }
    if (check_chain_dir(dfd, FWO_CHAIN_ROOT) != 0) {
        close(dfd);
        return -1;
    }
    for (size_t i = 0; i < sizeof(fwo_chain_components) / sizeof(fwo_chain_components[0]); i++) {
        int nfd = openat(dfd, fwo_chain_components[i], O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (nfd < 0) {
            fprintf(stderr, "[ERROR] cannot open directory component '%s': %s\n",
                    fwo_chain_components[i], strerror(errno));
            close(dfd);
            return -1;
        }
        close(dfd);
        dfd = nfd;
        if (check_chain_dir(dfd, fwo_chain_components[i]) != 0) {
            close(dfd);
            return -1;
        }
    }

    if (mkdirat(dfd, FWO_DATA_DIR_NAME, 0700) != 0 && errno != EEXIST) {
        fprintf(stderr, "[ERROR] cannot create %s: %s\n", FWO_DATA_DIR, strerror(errno));
        close(dfd);
        return -1;
    }
    int ddfd = openat(dfd, FWO_DATA_DIR_NAME, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    close(dfd);
    if (ddfd < 0) {
        fprintf(stderr, "[ERROR] cannot open %s: %s\n", FWO_DATA_DIR, strerror(errno));
        return -1;
    }
    struct stat st;
    if (fstat(ddfd, &st) != 0) {
        fprintf(stderr, "[ERROR] cannot stat %s: %s\n", FWO_DATA_DIR, strerror(errno));
        close(ddfd);
        return -1;
    }
    if (!S_ISDIR(st.st_mode) || st.st_uid != FWO_OWNER_UID || (st.st_mode & 07777) != 0700) {
        fprintf(stderr, "[ERROR] unsafe data directory %s: must be a root-owned directory with "
                "mode 0700 (uid %u, mode %04o)\n",
                FWO_DATA_DIR, (unsigned)st.st_uid, (unsigned)(st.st_mode & 07777));
        close(ddfd);
        return -1;
    }

    int fd = openat(ddfd, FWO_OUTPUT_NAME,
                    O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600);
    close(ddfd);
    if (fd < 0) {
        fprintf(stderr, "[ERROR] cannot open %s: %s\n", FWO_OUTPUT_PATH, strerror(errno));
        return -1;
    }
    if (fstat(fd, &st) != 0) {
        fprintf(stderr, "[ERROR] cannot stat %s: %s\n", FWO_OUTPUT_PATH, strerror(errno));
        close(fd);
        return -1;
    }
    if (!S_ISREG(st.st_mode) || st.st_uid != FWO_OWNER_UID || (st.st_mode & 07777) != 0600 ||
        st.st_nlink != 1) {
        fprintf(stderr, "[ERROR] unsafe output file %s: must be a root-owned regular file with "
                "mode 0600 and one link (uid %u, mode %04o, links %lu)\n",
                FWO_OUTPUT_PATH, (unsigned)st.st_uid, (unsigned)(st.st_mode & 07777),
                (unsigned long)st.st_nlink);
        close(fd);
        return -1;
    }
    int fl = fcntl(fd, F_GETFL);
    if (fl < 0 || fcntl(fd, F_SETFL, fl & ~O_NONBLOCK) != 0) {
        fprintf(stderr, "[ERROR] cannot clear O_NONBLOCK on %s: %s\n", FWO_OUTPUT_PATH, strerror(errno));
        close(fd);
        return -1;
    }
    FILE *fp = fdopen(fd, "a");
    if (!fp) {
        fprintf(stderr, "[ERROR] cannot fdopen %s: %s\n", FWO_OUTPUT_PATH, strerror(errno));
        close(fd);
        return -1;
    }
    g_obs_fp = fp;
    g_out_bytes = (uint64_t)st.st_size;
    return 0;
}

/* Free space available to the daemon on the output file system, in bytes. */
static int output_free_bytes(uint64_t *free_bytes)
{
    struct statvfs vfs;
    if (fstatvfs(fileno(g_obs_fp), &vfs) != 0)
        return -1;
    *free_bytes = (uint64_t)vfs.f_bavail * (uint64_t)vfs.f_frsize;
    return 0;
}

/* Startup refusal (exit 1) when the file has no room for the STARTED record
 * plus the service-record reserve below the size limit, or the file system
 * is below the free-space minimum. */
static int check_output_limits_at_startup(void)
{
    if (g_out_bytes + FWO_STARTED_MAX_BYTES + FWO_SERVICE_RESERVE_BYTES > g_max_output_bytes) {
        fprintf(stderr, "[ERROR] output file %s size %llu bytes leaves no room for the STARTED "
                "record and the %u-byte service-record reserve below the limit of %llu bytes; "
                "refusing to start\n", FWO_OUTPUT_PATH,
                (unsigned long long)g_out_bytes, FWO_SERVICE_RESERVE_BYTES,
                (unsigned long long)g_max_output_bytes);
        return -1;
    }
    uint64_t free_bytes = 0;
    if (output_free_bytes(&free_bytes) != 0) {
        fprintf(stderr, "[ERROR] cannot check free space for %s: %s\n", FWO_OUTPUT_PATH, strerror(errno));
        return -1;
    }
    if (free_bytes < g_min_free_bytes) {
        fprintf(stderr, "[ERROR] free space for %s is %llu bytes, below the minimum of %llu bytes; "
                "refusing to start\n", FWO_OUTPUT_PATH,
                (unsigned long long)free_bytes, (unsigned long long)g_min_free_bytes);
        return -1;
    }
    return 0;
}

// --- Output lines ------------------------------------------------------------

/* CLOCK_MONOTONIC in nanoseconds: the clock bpf_ktime_get_ns() reads, so
 * service-record ts_ns values are comparable with observation ts_ns. */
static uint64_t monotonic_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

/* Writes one complete JSONL line (rec, n bytes, already ending in '\n').
 * A line that does not fit is not written at all. `closing` lines
 * (LIMIT_REACHED and the DROPPED/STOPPED written while stopping) may use the
 * reserved space up to MAX_OUTPUT_BYTES; every other line must leave
 * FWO_SERVICE_RESERVE_BYTES free. Returns 0 when written, 1 when the line
 * does not fit, -1 on a write error (fatal, exit 4 unless an earlier fatal
 * code is set; nothing more is written afterwards). A failed fwrite() or
 * fflush() can leave part of the line in the file, so the file may end with
 * an incomplete line. The event_id counter advances only for a written
 * line. */
static int write_line(const char *rec, int n, int closing)
{
    if (!g_obs_fp || g_write_failed) return -1;
    uint64_t limit = g_max_output_bytes;
    if (!closing)
        limit = limit > FWO_SERVICE_RESERVE_BYTES ? limit - FWO_SERVICE_RESERVE_BYTES : 0;
    if (g_out_bytes + (uint64_t)n > limit)
        return 1;
    if (fwrite(rec, 1, (size_t)n, g_obs_fp) != (size_t)n || fflush(g_obs_fp) != 0) {
        g_write_failed = 1;
        set_fatal(FWO_EXIT_WRITE_ERROR, "[ERROR] write to %s failed: %s",
                  FWO_OUTPUT_PATH, strerror(errno));
        running = 0;
        return -1;
    }
    g_obs_event_id++;
    g_out_bytes += (uint64_t)n;
    g_bytes_since_space_check += (uint64_t)n;
    return 0;
}

/* Formats and writes one service record: schema_version, event_id, ts_ns,
 * status, then `fields` (already-formatted JSON members, each starting with
 * a comma, or ""). Returns as write_line(). */
static int write_service_record(const char *status, const char *fields, int closing)
{
    char rec[512];
    int n = snprintf(rec, sizeof(rec),
        "{\"schema_version\":1,\"event_id\":%llu,\"ts_ns\":%llu,\"status\":\"%s\"%s}\n",
        (unsigned long long)g_obs_event_id, (unsigned long long)monotonic_ns(), status, fields);
    if (n < 0 || (size_t)n >= sizeof(rec)) {
        set_fatal(FWO_EXIT_WRITE_ERROR, "[ERROR] write to %s failed: record formatting failed",
                  FWO_OUTPUT_PATH);
        running = 0;
        return -1;
    }
    return write_line(rec, n, closing);
}

/* STARTED is written outside the reserve: check_output_limits_at_startup()
 * has already guaranteed FWO_STARTED_MAX_BYTES of room before it. Returns 0
 * only when the line was written; any other result means the daemon must
 * not continue as started. */
static int write_started(void)
{
    char fields[64];
    snprintf(fields, sizeof(fields), ",\"daemon_version\":\"%s\"", VERSION);
    return write_service_record("STARTED", fields, 0) == 0 ? 0 : -1;
}

/* DROPPED: written when dropped_total or invalid_total grew since the last
 * DROPPED of this run. A periodic DROPPED that does not fit before the
 * reserve is a limit (see limit_reached). */
static void limit_reached(const char *reason);
static void write_dropped(int closing)
{
    if (g_dropped_total == g_dropped_reported && g_invalid_total == g_invalid_reported)
        return;
    char fields[256];
    snprintf(fields, sizeof(fields),
             ",\"dropped_total\":%llu,\"dropped_new\":%llu,\"invalid_total\":%llu,\"invalid_new\":%llu",
             (unsigned long long)g_dropped_total,
             (unsigned long long)(g_dropped_total - g_dropped_reported),
             (unsigned long long)g_invalid_total,
             (unsigned long long)(g_invalid_total - g_invalid_reported));
    int rc = write_service_record("DROPPED", fields, closing);
    if (rc == 1 && !closing) {
        limit_reached("MAX_OUTPUT_BYTES");
        rc = write_service_record("DROPPED", fields, 1);
    }
    if (rc == 0) {
        g_dropped_reported = g_dropped_total;
        g_invalid_reported = g_invalid_total;
    }
}

static void write_stopped(int exit_code)
{
    char fields[160];
    snprintf(fields, sizeof(fields), ",\"dropped_total\":%llu,\"invalid_total\":%llu,\"exit_code\":%d",
             (unsigned long long)g_dropped_total, (unsigned long long)g_invalid_total, exit_code);
    write_service_record("STOPPED", fields, 1);
}

/* Output limit (exit 5): records the fatal condition, writes LIMIT_REACHED
 * with the current output size and free space (null if it cannot be read),
 * and stops the loop. Only the first limit is recorded. */
static void limit_reached(const char *reason)
{
    if (g_fatal_code) return;
    uint64_t free_bytes = 0;
    int have_free = output_free_bytes(&free_bytes) == 0;
    if (strcmp(reason, "MIN_FREE_BYTES") == 0)
        set_fatal(FWO_EXIT_LIMIT, "[ERROR] output limit reached: free space for %s is %llu bytes, "
                  "below the minimum of %llu bytes", FWO_OUTPUT_PATH,
                  (unsigned long long)free_bytes, (unsigned long long)g_min_free_bytes);
    else
        set_fatal(FWO_EXIT_LIMIT, "[ERROR] output limit reached: %s is %llu bytes, within %u bytes "
                  "of the limit of %llu bytes", FWO_OUTPUT_PATH,
                  (unsigned long long)g_out_bytes, FWO_SERVICE_RESERVE_BYTES,
                  (unsigned long long)g_max_output_bytes);
    running = 0;
    char fields[192];
    char free_str[32];
    if (have_free)
        snprintf(free_str, sizeof(free_str), "%llu", (unsigned long long)free_bytes);
    else
        snprintf(free_str, sizeof(free_str), "null");
    snprintf(fields, sizeof(fields), ",\"reason\":\"%s\",\"output_bytes\":%llu,\"free_bytes\":%s",
             reason, (unsigned long long)g_out_bytes, free_str);
    write_service_record("LIMIT_REACHED", fields, 1);
}

/* Runtime free-space check: below the minimum is a fatal limit (exit 5). */
static void check_free_space_runtime(void)
{
    if (g_fatal_code || !g_obs_fp)
        return;
    uint64_t free_bytes = 0;
    g_bytes_since_space_check = 0;
    if (output_free_bytes(&free_bytes) != 0) {
        set_fatal(FWO_EXIT_WRITE_ERROR, "[ERROR] write to %s failed: cannot check free space: %s",
                  FWO_OUTPUT_PATH, strerror(errno));
        running = 0;
        return;
    }
    if (free_bytes < g_min_free_bytes)
        limit_reached("MIN_FREE_BYTES");
}

// --- Event handling ----------------------------------------------------------

/* JSON string encoding of a NUL-terminated field of at most src_max bytes.
 *
 * UTF-8: a valid UTF-8 sequence (RFC 3629: no overlong forms, no surrogates,
 * nothing above U+10FFFF) is copied unchanged. Each maximal invalid subpart
 * is replaced by U+FFFD and *lossy is set. When `truncated` is set, an
 * incomplete but otherwise valid sequence at the very end of the field is a
 * character cut by the truncation: it is dropped, and that alone does not
 * set *lossy.
 *
 * Escaping (unchanged from earlier versions): '"' and '\\' are
 * backslash-escaped, '\n' and '\r' become \n and \r, every other byte
 * 0x01..0x1F becomes \u00XX (lowercase hex); everything else is copied.
 * dst must hold JSON_ESC_SIZE(src_max) bytes (the worst case: 6 output bytes
 * per input byte); the output is never truncated. */
#define JSON_ESC_SIZE(n) (6 * (n) + 1)

static void json_escape(char *dst, size_t dst_sz, const char *src, size_t src_max,
                        int truncated, int *lossy)
{
    static const char hex[] = "0123456789abcdef";
    if (dst_sz == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t len = 0;
    while (len < src_max && src[len]) len++;
    const unsigned char *s = (const unsigned char *)src;

    size_t j = 0;
    size_t i = 0;
    while (i < len && j + 6 < dst_sz) {
        unsigned char c = s[i];
        if (c < 0x80) {
            if (c == '"' || c == '\\') {
                dst[j++] = '\\';
                dst[j++] = (char)c;
            } else if (c == '\n') {
                dst[j++] = '\\';
                dst[j++] = 'n';
            } else if (c == '\r') {
                dst[j++] = '\\';
                dst[j++] = 'r';
            } else if (c < 0x20) {
                dst[j++] = '\\';
                dst[j++] = 'u';
                dst[j++] = '0';
                dst[j++] = '0';
                dst[j++] = hex[c >> 4];
                dst[j++] = hex[c & 0xf];
            } else {
                dst[j++] = (char)c;
            }
            i++;
            continue;
        }

        /* Multi-byte lead: expected length and the valid range of the
         * second byte (Unicode Table 3-7). */
        size_t need = 0;
        unsigned char lo = 0x80, hi = 0xBF;
        if (c >= 0xC2 && c <= 0xDF)      need = 2;
        else if (c == 0xE0)              { need = 3; lo = 0xA0; }
        else if (c >= 0xE1 && c <= 0xEC) need = 3;
        else if (c == 0xED)              { need = 3; hi = 0x9F; }
        else if (c >= 0xEE && c <= 0xEF) need = 3;
        else if (c == 0xF0)              { need = 4; lo = 0x90; }
        else if (c >= 0xF1 && c <= 0xF3) need = 4;
        else if (c == 0xF4)              { need = 4; hi = 0x8F; }

        size_t k = 1;   /* bytes of a valid prefix consumed so far */
        if (need) {
            while (k < need && i + k < len) {
                unsigned char cc = s[i + k];
                unsigned char klo = (k == 1) ? lo : 0x80;
                unsigned char khi = (k == 1) ? hi : 0xBF;
                if (cc < klo || cc > khi) break;
                k++;
            }
        }
        if (need && k == need) {
            for (size_t m = 0; m < need; m++)
                dst[j++] = (char)s[i + m];
            i += need;
            continue;
        }
        if (need && truncated && i + k == len) {
            /* A character cut by the truncation at the end of the field. */
            i = len;
            break;
        }
        /* Invalid lead byte, or a valid prefix that ends early: one U+FFFD
         * for the maximal subpart. */
        dst[j++] = (char)0xEF;
        dst[j++] = (char)0xBF;
        dst[j++] = (char)0xBD;
        if (lossy) *lossy = 1;
        i += k;
    }
    dst[j] = '\0';
}

/* Writes one canonical observation record to the output file. Writes only
 * this schema's own fields, no other shared state. ino/dev are present only
 * for identity "inode"; entropy_sample_score is null when the WRITE sample
 * could not be read; each flag member is present only when true (path2_*
 * only for RENAME). The record is formatted completely first. A record that
 * does not fit before the service-record reserve is not written and not
 * counted as dropped or invalid; it is a limit (exit 5). Every write and
 * flush is checked: a failure is fatal (exit 4) and can leave part of the
 * line in the file. */
static void write_observation_json(const struct fw_observation *o)
{
    if (!g_obs_fp || g_fatal_code) return;

    int is_rename = (o->action == FW_OBS_RENAME);
    int comm_lossy = 0, path_lossy = 0, path2_lossy = 0;
    /* comm is cut by the kernel at 15 bytes, so a full-length comm may end
     * in a cut character; path/path2 are cut only when BPF flagged them. */
    int comm_full = strnlen(o->comm, sizeof(o->comm)) >= sizeof(o->comm) - 1;

    char comm_esc[JSON_ESC_SIZE(sizeof(o->comm))];
    char path_esc[JSON_ESC_SIZE(sizeof(o->path))];
    char path2_esc[JSON_ESC_SIZE(sizeof(o->path2))];
    json_escape(comm_esc,  sizeof(comm_esc),  o->comm,  sizeof(o->comm),
                comm_full, &comm_lossy);
    json_escape(path_esc,  sizeof(path_esc),  o->path,  sizeof(o->path),
                (o->flags & FW_OBS_F_PATH_TRUNCATED) != 0, &path_lossy);
    json_escape(path2_esc, sizeof(path2_esc), o->path2, sizeof(o->path2),
                is_rename && (o->flags & FW_OBS_F_PATH2_TRUNCATED) != 0, &path2_lossy);

    char ident[96];
    if (o->identity_kind == FW_ID_INODE)
        snprintf(ident, sizeof(ident), "\"identity\":\"inode\",\"ino\":%llu,\"dev\":%u",
                 (unsigned long long)o->ino, o->dev);
    else if (o->identity_kind == FW_ID_PATH_ONLY)
        snprintf(ident, sizeof(ident), "\"identity\":\"path_only\"");
    else
        snprintf(ident, sizeof(ident), "\"identity\":\"unknown\"");

    char entropy[16];
    if (o->flags & FW_OBS_F_SAMPLE_UNREAD)
        snprintf(entropy, sizeof(entropy), "null");
    else
        snprintf(entropy, sizeof(entropy), "%u", o->entropy_sample_score);

    char fl[192];
    snprintf(fl, sizeof(fl), "%s%s%s%s%s%s%s",
             (o->flags & FW_OBS_F_PATH_TRUNCATED)  ? ",\"path_truncated\":true" : "",
             (o->flags & FW_OBS_F_PATH_READ_ERROR) ? ",\"path_read_error\":true" : "",
             path_lossy                            ? ",\"path_lossy\":true" : "",
             (is_rename && (o->flags & FW_OBS_F_PATH2_TRUNCATED))  ? ",\"path2_truncated\":true" : "",
             (is_rename && (o->flags & FW_OBS_F_PATH2_READ_ERROR)) ? ",\"path2_read_error\":true" : "",
             (is_rename && path2_lossy)            ? ",\"path2_lossy\":true" : "",
             comm_lossy                            ? ",\"comm_lossy\":true" : "");

    char rec[4096];
    int n = snprintf(rec, sizeof(rec),
        "{\"schema_version\":%u,\"event_id\":%llu,\"ts_ns\":%llu,\"pid\":%u,"
        "\"proc_start_time\":%llu,\"uid\":%u,\"ppid\":%u,\"comm\":\"%s\","
        "\"action\":\"%s\",%s,"
        "\"bytes\":%llu,\"entropy_sample_score\":%s,"
        "\"path\":\"%s\",\"path2\":\"%s\"%s}\n",
        o->schema_version, (unsigned long long)g_obs_event_id,
        (unsigned long long)o->ts_ns, o->pid,
        (unsigned long long)o->proc_start_time, o->uid, o->ppid, comm_esc,
        fw_obs_action_str(o->action), ident,
        (unsigned long long)o->bytes, entropy,
        path_esc, path2_esc, fl);
    if (n < 0 || (size_t)n >= sizeof(rec)) {
        set_fatal(FWO_EXIT_WRITE_ERROR, "[ERROR] write to %s failed: record formatting failed",
                  FWO_OUTPUT_PATH);
        running = 0;
        return;
    }

    int rc = write_line(rec, n, 0);
    if (rc == 1) {
        limit_reached("MAX_OUTPUT_BYTES");
        return;
    }
    if (rc == 0 && g_bytes_since_space_check >= FWO_SPACE_CHECK_BYTES)
        check_free_space_runtime();
}

/* ring_buffer__add callback for the "observations" map. Reads the raw
 * fw_observation record and writes it to the output file. A record whose
 * size is not sizeof(struct fw_observation) is discarded and counted in
 * invalid_total. After a fatal condition it returns -1, which stops the
 * current ring_buffer__poll(). */
static int handle_observation(void *ctx, void *data, size_t size)
{
    (void)ctx;
    if (g_fatal_code) return -1;
    if (size != sizeof(struct fw_observation)) {
        g_invalid_total++;
        return 0;
    }
    const struct fw_observation *o = (const struct fw_observation *)data;
    write_observation_json(o);
    return g_fatal_code ? -1 : 0;
}

// --- Kernel drop counter -----------------------------------------------------

/* obs_rsv_fail is a per-CPU counter of observations the BPF side could not
 * reserve in the ring buffer; the total is the sum over all possible CPUs. */
static int read_drop_counter(struct bpf_map *map, uint64_t *total)
{
    int ncpu = libbpf_num_possible_cpus();
    if (ncpu <= 0) {
        errno = ncpu < 0 ? -ncpu : EINVAL;
        return -1;
    }
    uint64_t *vals = calloc((size_t)ncpu, sizeof(uint64_t));
    if (!vals)
        return -1;
    __u32 key = 0;
    int rc = bpf_map__lookup_elem(map, &key, sizeof(key), vals,
                                  (size_t)ncpu * sizeof(uint64_t), 0);
    if (rc != 0) {
        free(vals);
        errno = -rc;
        return -1;
    }
    uint64_t sum = 0;
    for (int i = 0; i < ncpu; i++)
        sum += vals[i];
    free(vals);
    *total = sum;
    return 0;
}

/* Reads the counter, reports growth since the last report on stderr, and
 * writes a DROPPED service record when dropped or invalid records grew.
 * `closing` is set for the check made while stopping. A read failure is
 * fatal: losses could no longer be reported. */
static void report_drops(struct bpf_map *map, uint64_t *reported, int closing)
{
    uint64_t total = 0;
    if (read_drop_counter(map, &total) != 0) {
        set_fatal(FWO_EXIT_FAILURE, "[ERROR] cannot read obs_rsv_fail: %s", strerror(errno));
        running = 0;
        return;
    }
    if (total > *reported) {
        fprintf(stderr, "[WARN] observations dropped by kernel ring buffer: total=%llu new=%llu\n",
                (unsigned long long)total, (unsigned long long)(total - *reported));
        *reported = total;
    }
    g_dropped_total = total;
    write_dropped(closing);
}

// --- Requirements ------------------------------------------------------------

static int check_requirements(void)
{
    if (geteuid() != 0) {
        fprintf(stderr, "[ERROR] Root required (sudo)\n");
        return -1;
    }
    struct stat st;
    if (stat("/sys/kernel/btf/vmlinux", &st) < 0) {
        fprintf(stderr, "[ERROR] BTF not found\n");
        return -1;
    }
    return 0;
}

static void usage(const char *prog)
{
    printf("FileEviron Observation v%s - eBPF file-activity observer, observation only\n\n", VERSION);
    printf("Usage: %s [options]\n\n", prog);
    printf("Logs file-activity records (CREATE/RENAME/UNLINK/READ/WRITE/MMAP/MSYNC/\n");
    printf("MUNMAP) to %s. Observation only: does not\n", FWO_OUTPUT_PATH);
    printf("evaluate, does not make decisions, does not block.\n\n");
    printf("Options:\n");
    printf("  -h     help\n\n");
    printf("Exit codes: 0 done, 1 refused to start or failed, 3 done but the kernel\n");
    printf("dropped observations, 4 output write error, 5 output limit reached.\n\n");
}

static double monotonic_sec(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

// --- main --------------------------------------------------------------------

int main(int argc, char **argv)
{
    int opt, err = 0;
    int exit_code = FWO_EXIT_OK;
    int started = 0;
    struct bpf_link *links[14] = {};
#define LINK_COUNT (sizeof(links) / sizeof(links[0]))
    struct ring_buffer *rb = NULL;
    struct bpf_map *drop_map = NULL;
    uint64_t drops_reported = 0;

    /* Sets this process's own name so that later self-identification by
     * process name is unambiguous. Threads created later inherit the name.
     * Fail closed: nothing has been acquired yet, so refusing here leaves
     * nothing behind. Residual limitation: between exec and this call the
     * name is still the executable's basename. */
    if (prctl(PR_SET_NAME, "fileeviron-obs", 0, 0, 0) != 0) {
        fprintf(stderr, "[ERROR] cannot set process name: %s\n", strerror(errno));
        return FWO_EXIT_FAILURE;
    }
    setvbuf(stdout, NULL, _IOLBF, 0);

    while ((opt = getopt_long(argc, argv, "h", NULL, NULL)) != -1) {
        switch (opt) {
        case 'h': usage(argv[0]); return FWO_EXIT_OK;
        default:  usage(argv[0]); return FWO_EXIT_FAILURE;
        }
    }
    if (optind < argc) {
        fprintf(stderr, "[ERROR] unexpected argument: %s (the daemon takes no arguments)\n",
                argv[optind]);
        return FWO_EXIT_FAILURE;
    }

    umask(077);

    if (check_requirements() < 0) return FWO_EXIT_FAILURE;
    if (check_namespaces() < 0) return FWO_EXIT_FAILURE;
    if (acquire_instance_lock() < 0) return FWO_EXIT_FAILURE;

    if (open_output() != 0) return FWO_EXIT_FAILURE;
    if (check_output_limits_at_startup() != 0) {
        exit_code = FWO_EXIT_FAILURE;
        goto cleanup;
    }
    fprintf(stderr, "[INFO] writing canonical observations to %s\n", FWO_OUTPUT_PATH);

    /* Handlers are installed before anything is loaded into the kernel, so a
     * signal at any later point ends in the normal shutdown path. No
     * SA_RESTART: ring_buffer__poll() returns -EINTR, handled below. */
    {
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = sig_handler;
        sigemptyset(&sa.sa_mask);
        int sigs[] = { SIGINT, SIGTERM, SIGHUP, SIGQUIT };
        for (size_t i = 0; i < sizeof(sigs) / sizeof(sigs[0]); i++) {
            if (sigaction(sigs[i], &sa, NULL) != 0) {
                fprintf(stderr, "[ERROR] sigaction: %s\n", strerror(errno));
                exit_code = FWO_EXIT_FAILURE;
                goto cleanup;
            }
        }
        struct sigaction ign;
        memset(&ign, 0, sizeof(ign));
        ign.sa_handler = SIG_IGN;
        sigemptyset(&ign.sa_mask);
        if (sigaction(SIGPIPE, &ign, NULL) != 0) {
            fprintf(stderr, "[ERROR] sigaction: %s\n", strerror(errno));
            exit_code = FWO_EXIT_FAILURE;
            goto cleanup;
        }
    }

    /* The BPF object is embedded in this binary (fileeviron.skel.h); no file
     * is read from the current directory or anywhere else. */
    {
        size_t obj_sz = 0;
        const void *obj_bytes = fileeviron_bpf__elf_bytes(&obj_sz);
        LIBBPF_OPTS(bpf_object_open_opts, open_opts, .object_name = "fileeviron");
        obj = bpf_object__open_mem(obj_bytes, obj_sz, &open_opts);
        if (!obj) {
            fprintf(stderr, "[ERROR] open: %s\n", strerror(errno));
            exit_code = FWO_EXIT_FAILURE;
            goto cleanup;
        }
    }

    err = bpf_object__load(obj);
    if (err) {
        fprintf(stderr, "[ERROR] load: %s\n", strerror(-err));
        exit_code = FWO_EXIT_FAILURE;
        goto cleanup;
    }

    drop_map = bpf_object__find_map_by_name(obj, "obs_rsv_fail");
    if (!drop_map) {
        fprintf(stderr, "[ERROR] obs_rsv_fail map not found\n");
        exit_code = FWO_EXIT_FAILURE;
        goto cleanup;
    }

    /* Config: enabled and dry_run are written here once. dry_run is a reserved
     * field: userspace always writes 1 and no BPF hook reads it. */
    {
        struct bpf_map *cfg_map = bpf_object__find_map_by_name(obj, "global_config");
        struct fw_config cfg = {
            .enabled  = 1,
            .dry_run  = 1,
        };
        __u32 key = 0;
        int cfg_rc = cfg_map
                ? bpf_map__update_elem(cfg_map, &key, sizeof(key), &cfg, sizeof(cfg), BPF_ANY)
                : -ENOENT;
        if (cfg_rc) {
            fprintf(stderr, "[ERROR] global_config %s: %s\n",
                    cfg_map ? "update failed" : "not found", strerror(-cfg_rc));
            exit_code = FWO_EXIT_FAILURE;
            goto cleanup;
        }
    }

    printf("+==============================================+\n");
    printf("|      FileEviron Observation v%-16s|\n", VERSION);
    printf("|      observation only                        |\n");
    printf("+==============================================+\n\n");

    /* Store our PID in self_pid_map so BPF hooks can exclude the observer's own activity */
    {
        __u32 key = 0;
        __u32 pid = (__u32)getpid();
        struct bpf_map *self_pid_m = bpf_object__find_map_by_name(obj, "self_pid_map");
        int sp_rc = self_pid_m
                ? bpf_map__update_elem(self_pid_m, &key, sizeof(key), &pid, sizeof(pid), BPF_ANY)
                : -ENOENT;
        if (sp_rc) {
            fprintf(stderr, "[ERROR] self_pid_map %s: %s - refusing to attach without observer self-exclusion\n",
                    self_pid_m ? "update failed" : "not found", strerror(-sp_rc));
            exit_code = FWO_EXIT_FAILURE;
            goto cleanup;
        }
    }

    // Attach all hooks; any missing or failed program is a refusal.
    const char *prog_names[] = {
        "handle_rename",
        "handle_renameat2",
        "handle_unlink",
        "handle_unlinkat",
        "handle_write",
        "handle_openat",
        "handle_read",
        "handle_mmap",
        "handle_mmap_ret",
        "handle_msync",
        "handle_munmap",
        "handle_writev",
        "handle_pwrite64",
        "handle_munmap_ret",
    };

    _Static_assert(sizeof(prog_names) / sizeof(prog_names[0]) == LINK_COUNT,
                   "prog_names[] and links[] must have the same element count");

    for (int i = 0; i < (int)LINK_COUNT; i++) {
        struct bpf_program *prog =
            bpf_object__find_program_by_name(obj, prog_names[i]);
        if (!prog) {
            fprintf(stderr, "[ERROR] %s not found\n", prog_names[i]);
            exit_code = FWO_EXIT_FAILURE;
            goto cleanup;
        }
        links[i] = bpf_program__attach(prog);
        if (!links[i]) {
            fprintf(stderr, "[ERROR] attach %s: %s\n",
                    prog_names[i], strerror(errno));
            exit_code = FWO_EXIT_FAILURE;
            goto cleanup;
        }
        printf("[OK] Hook %-20s attached\n", prog_names[i]);
    }

    /* Links are NOT pinned to bpffs and /sys/fs/bpf is not remounted. A link
     * lives exactly as long as this process: links[] are destroyed at
     * cleanup, and if the process dies without cleanup the kernel releases
     * them when its file descriptors are closed. */

    // Observation ring buffer: the primary and only output channel.
    struct bpf_map *obs_map = bpf_object__find_map_by_name(obj, "observations");
    if (!obs_map) {
        fprintf(stderr, "[ERROR] observations map not found\n");
        exit_code = FWO_EXIT_FAILURE;
        goto cleanup;
    }
    rb = ring_buffer__new(bpf_map__fd(obs_map), handle_observation, NULL, NULL);
    if (!rb) {
        fprintf(stderr, "[ERROR] ring buffer: %s\n", strerror(errno));
        exit_code = FWO_EXIT_FAILURE;
        goto cleanup;
    }
    printf("[OK] observations ringbuf attached\n");

    printf("\n[OK] FileEviron Observation started! Ctrl+C to stop.\n");
    /* First line of this run: STARTED, event_id 0, written before the loop;
     * observations queued in the ring buffer are read only by the loop, so
     * they follow it. If STARTED cannot be written the daemon does not
     * become started: it reports the error and exits through cleanup. */
    if (write_started() != 0) {
        if (!g_fatal_code)
            set_fatal(FWO_EXIT_WRITE_ERROR, "[ERROR] write to %s failed: no room for the STARTED record",
                      FWO_OUTPUT_PATH);
        fprintf(stderr, "%s\n", g_fatal_msg);
        exit_code = g_fatal_code;
        goto cleanup;
    }
    started = 1;

    double next_check = monotonic_sec() + FWO_PERIODIC_CHECK_SEC;
    while (running) {
        err = ring_buffer__poll(rb, 200);
        if (g_fatal_code) break;
        if (err == -EINTR) { if (!running) break; continue; }
        if (err < 0) {
            set_fatal(FWO_EXIT_FAILURE, "[ERROR] ring buffer poll failed: %s", strerror(-err));
            break;
        }
        double now = monotonic_sec();
        if (now >= next_check) {
            next_check = now + FWO_PERIODIC_CHECK_SEC;
            report_drops(drop_map, &drops_reported, 0);
            check_free_space_runtime();
        }
    }

    printf("\n[STOP] Shutting down FileEviron Observation...\n");
    /* Detach the hooks; then, unless a fatal condition is already recorded,
     * drain what the ring buffer holds; then read the drop counter for the
     * last time. Detaching does not wait for hook runs already in progress:
     * records they submit after the drain are not written (the drain also
     * stops at a record that is not yet complete), and their failed
     * reservations can come after the last counter read. After a fatal
     * condition the drain is skipped: records left in the ring buffer are
     * neither written nor counted. */
    for (int i = 0; i < (int)LINK_COUNT; i++) {
        if (links[i]) {
            bpf_link__destroy(links[i]);
            links[i] = NULL;
        }
    }
    if (!g_fatal_code) {
        int c = ring_buffer__consume(rb);
        if (c < 0 && !g_fatal_code)
            set_fatal(FWO_EXIT_FAILURE, "[ERROR] final ring buffer drain failed: %s", strerror(-c));
    }
    report_drops(drop_map, &drops_reported, 1);

    /* Last line of this run: STOPPED, with the exit code known at this point.
     * After a normal stop it follows the final drain and the last DROPPED;
     * after a fatal condition the drain was skipped or cut short. A failure
     * to write STOPPED or to flush/close the file is fatal with exit 4 unless
     * an earlier fatal code is set, which is then kept; a STOPPED already
     * written keeps the code it was written with. */
    write_stopped(g_fatal_code ? g_fatal_code
                               : (drops_reported > 0 ? FWO_EXIT_DROPPED : FWO_EXIT_OK));

cleanup:
    if (g_obs_fp) {
        int ferr = 0;
        if (fflush(g_obs_fp) != 0)
            ferr = errno;
        if (fclose(g_obs_fp) != 0 && !ferr)
            ferr = errno;
        g_obs_fp = NULL;
        if (ferr && started)
            set_fatal(FWO_EXIT_WRITE_ERROR, "[ERROR] write to %s failed: %s",
                      FWO_OUTPUT_PATH, strerror(ferr));
    }
    if (rb) ring_buffer__free(rb);
    for (int i = 0; i < (int)LINK_COUNT; i++)
        if (links[i]) bpf_link__destroy(links[i]);
    if (obj) bpf_object__close(obj);

    if (!started)
        return exit_code;           /* the [ERROR] line printed at the failure is the last line */
    if (g_fatal_code) {
        fprintf(stderr, "%s\n", g_fatal_msg);
        return g_fatal_code;
    }
    if (drops_reported > 0) {
        fprintf(stderr, "[WARN] Done with dropped observations: total=%llu\n",
                (unsigned long long)drops_reported);
        return FWO_EXIT_DROPPED;
    }
    printf("[OK] Done\n");
    return FWO_EXIT_OK;
}
