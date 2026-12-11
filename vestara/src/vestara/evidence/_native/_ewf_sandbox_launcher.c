/* SPDX-License-Identifier: GPL-3.0-or-later
 *
 * VESTARA OS v0.2.0 — Phase 4b Hardened C11 Sandbox Launcher (Mechanism B, Rev 3)
 *
 * Responsibilities:
 *   1. Strict CLI validation with ZERO replaceable host pathnames for snapshot,
 *      shim, python-src, or root-stage: receives already-open directory file
 *      descriptors (--snap-fd, --shim-fd, --python-src-fd) plus expected
 *      (st_dev, st_ino) pairs for all three directories.
 *   2. Production Mode 1 (--mode privileged): requires euid == 0 and non-zero
 *      target UID/GID (default 65534:65534). Validates root ownership (uid 0),
 *      no group/world write bits (0022), and recursive symlink-free trust of the
 *      Python worker source tree (--python-src-fd). Clones detached mounts via
 *      open_tree(AT_EMPTY_PATH | OPEN_TREE_CLONE) before unshare(CLONE_NEWNS),
 *      establishes 5 namespaces (CLONE_NEWNS|NEWPID|NEWNET|NEWIPC|NEWUTS), forks
 *      PID 1, sets isolated hostname "vestara-verify", mounts a private
 *      namespace-local tmpfs staging root (unreachable from host), attaches
 *      snap/shim/python-src via move_mount(MOVE_MOUNT_F_EMPTY_PATH) with no
 *      pathname resolution for the host-side mount source (destination lookup
 *      strictly confined to the private staging root), revalidates
 *      (st_dev, st_ino) before mounting, after mounting, and after pivot_root,
 *      constructs allowlist-only /proc ({1, self}), drops bounding and ambient
 *      capabilities BEFORE setgroups(0, NULL) / setresgid / setresuid, clears
 *      all caps via SYS_capset(0), sets PR_SET_NO_NEW_PRIVS=1 and
 *      PR_SET_DUMPABLE=0.
 *   3. Test-only unprivileged mode (--mode userns-test): unconditionally
 *      refused whenever euid == 0. Adds CLONE_NEWUSER mapping namespace 0:0
 *      to invoking host uid:gid for non-production Debian 13 unit testing.
 *   4. Hardens file descriptors strictly to:
 *        fd 0: inherited O_RDONLY request pipe
 *        fd 1: sandboxed /dev/null (O_WRONLY)
 *        fd 2: inherited O_WRONLY bounded stderr pipe
 *        fd 3: inherited O_WRONLY bounded JSON response pipe
 *        fd >= 4: closed via close_range(4, ~0U, 0)
 *   5. Enforces RLIMIT_AS, RLIMIT_CPU, RLIMIT_FSIZE=0, RLIMIT_CORE=0, and
 *      RLIMIT_NOFILE immediately before clean-environment execve() of
 *      /usr/bin/python3 -I -B -u /opt/vestara/src/vestara/evidence/ewf_verify_worker.py.
 *
 * Direct ELF linkage requirement: DT_NEEDED strictly {"libc.so.6"}.
 */

#define _GNU_SOURCE

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef SYS_pivot_root
#define SYS_pivot_root 155
#endif

#ifndef SYS_capset
#define SYS_capset 126
#endif

#ifndef SYS_close_range
#define SYS_close_range 436
#endif

#ifndef SYS_open_tree
#define SYS_open_tree 428
#endif

#ifndef SYS_move_mount
#define SYS_move_mount 429
#endif

#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif

#ifndef OPEN_TREE_CLONE
#define OPEN_TREE_CLONE 1U
#endif

#ifndef OPEN_TREE_CLOEXEC
#define OPEN_TREE_CLOEXEC O_CLOEXEC
#endif

#ifndef MOVE_MOUNT_F_EMPTY_PATH
#define MOVE_MOUNT_F_EMPTY_PATH 0x00000004U
#endif

#ifndef PR_CAPBSET_DROP
#define PR_CAPBSET_DROP 24
#endif

#ifndef PR_SET_NO_NEW_PRIVS
#define PR_SET_NO_NEW_PRIVS 38
#endif

#ifndef PR_CAP_AMBIENT
#define PR_CAP_AMBIENT 47
#endif

#ifndef PR_CAP_AMBIENT_CLEAR_ALL
#define PR_CAP_AMBIENT_CLEAR_ALL 4
#endif

#ifndef PR_SET_DUMPABLE
#define PR_SET_DUMPABLE 4
#endif

#ifndef PR_SET_PDEATHSIG
#define PR_SET_PDEATHSIG 1
#endif

#ifndef MNT_DETACH
#define MNT_DETACH 2
#endif

#define VESTARA_CAP_VERSION_3 0x20080522U
#define VESTARA_DEFAULT_UID 65534U
#define VESTARA_DEFAULT_GID 65534U

#define VESTARA_MIN_RLIMIT_AS (64ULL * 1024ULL * 1024ULL)
#define VESTARA_MAX_RLIMIT_AS (64ULL * 1024ULL * 1024ULL * 1024ULL)
#define VESTARA_MIN_RLIMIT_CPU 1ULL
#define VESTARA_MAX_RLIMIT_CPU 86400ULL
#define VESTARA_MIN_RLIMIT_NOFILE 32ULL
#define VESTARA_MAX_RLIMIT_NOFILE 65536ULL

#define VESTARA_SANDBOX_HOSTNAME "vestara-verify"
#define VESTARA_PYTHON_BIN "/usr/bin/python3"
#define VESTARA_WORKER_SCRIPT "/opt/vestara/src/vestara/evidence/ewf_verify_worker.py"
#define VESTARA_WORKER_REL_PATH "vestara/evidence/ewf_verify_worker.py"
#define VESTARA_MAX_PYSRC_DEPTH 32U
#define VESTARA_MAX_PYSRC_ENTRIES 8192U

typedef struct {
    uint32_t version;
    int32_t pid;
} vestara_cap_header_t;

typedef struct {
    uint32_t effective;
    uint32_t permitted;
    uint32_t inheritable;
} vestara_cap_data_t;

typedef enum {
    MODE_UNSET = 0,
    MODE_PRIVILEGED = 1,
    MODE_USERNS_TEST = 2
} launcher_mode_t;

typedef struct {
    int snap_fd;
    uint64_t snap_dev;
    uint64_t snap_ino;
    bool has_snap_fd;
    bool has_snap_dev;
    bool has_snap_ino;

    int shim_fd;
    uint64_t shim_dev;
    uint64_t shim_ino;
    bool has_shim_fd;
    bool has_shim_dev;
    bool has_shim_ino;

    int python_src_fd;
    uint64_t python_src_dev;
    uint64_t python_src_ino;
    bool has_python_src_fd;
    bool has_python_src_dev;
    bool has_python_src_ino;

    /* Detached mount fds created via open_tree(OPEN_TREE_CLONE) before
     * unshare(CLONE_NEWNS) in privileged Mode 1 (-1 in userns-test mode).
     */
    int snap_tree_fd;
    int shim_tree_fd;
    int python_src_tree_fd;

    uint64_t rlimit_as;
    uint64_t rlimit_cpu;
    uint64_t rlimit_nofile;
    bool has_rlimit_as;
    bool has_rlimit_cpu;
    bool has_rlimit_nofile;

    launcher_mode_t mode;
    uint32_t target_uid;
    uint32_t target_gid;
    int response_fd;
} launcher_config_t;

static void die_msg(const char *fmt, ...) __attribute__((noreturn, format(printf, 1, 2)));
static void die_errno(const char *ctx) __attribute__((noreturn));

static void die_msg(const char *fmt, ...) {
    va_list ap;
    (void)fputs("vestara-sandbox-launcher: ", stderr);
    va_start(ap, fmt);
    (void)vfprintf(stderr, fmt, ap);
    va_end(ap);
    (void)fputc('\n', stderr);
    (void)fflush(stderr);
    _exit(125);
}

static void die_errno(const char *ctx) {
    int err = errno;
    die_msg("%s: %s (errno=%d)", ctx, strerror(err), err);
}

static bool parse_u64(const char *s, uint64_t *out) {
    if (s == NULL || s[0] == '\0' || s[0] == '-' || s[0] == '+') {
        return false;
    }
    char *end = NULL;
    errno = 0;
    unsigned long long val = strtoull(s, &end, 10);
    if (errno != 0 || end == NULL || *end != '\0') {
        return false;
    }
    *out = (uint64_t)val;
    return true;
}

static bool parse_fd_ge4(const char *s, int *out) {
    uint64_t tmp = 0;
    if (!parse_u64(s, &tmp) || tmp < 4ULL || tmp > 1048576ULL) {
        return false;
    }
    *out = (int)tmp;
    return true;
}

static void write_proc_file(const char *path, const char *content) {
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) {
        die_errno(path);
    }
    size_t len = strlen(content);
    ssize_t written = write(fd, content, len);
    int saved_err = errno;
    (void)close(fd);
    if (written < 0 || (size_t)written != len) {
        errno = (written < 0) ? saved_err : EIO;
        die_errno(path);
    }
}

static void join_path(char *buf, size_t buf_sz, const char *base, const char *rel) {
    int n = snprintf(buf, buf_sz, "%s/%s", base, rel);
    if (n < 0 || (size_t)n >= buf_sz) {
        die_msg("path buffer overflow joining %s and %s", base, rel);
    }
}

static void format_proc_fd_path(char *buf, size_t buf_sz, int fd) {
    int n = snprintf(buf, buf_sz, "/proc/self/fd/%d", fd);
    if (n < 0 || (size_t)n >= buf_sz) {
        die_msg("proc fd path overflow for fd %d", fd);
    }
}

static int clone_detached_tree(int dir_fd, const char *label) {
    long fd = syscall(
        SYS_open_tree,
        dir_fd,
        "",
        (unsigned int)(AT_EMPTY_PATH | OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC)
    );
    if (fd < 0) {
        die_errno(label);
    }
    return (int)fd;
}

static void checked_mkdir(const char *path, mode_t mode) {
    if (mkdir(path, mode) != 0 && errno != EEXIST) {
        die_errno(path);
    }
}

static void checked_touch_empty(const char *path, mode_t mode) {
    int fd = open(path, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, mode);
    if (fd < 0) {
        die_errno(path);
    }
    if (close(fd) != 0) {
        die_errno("close(touch)");
    }
}

static void checked_mount(
    const char *src,
    const char *dst,
    const char *fstype,
    unsigned long flags,
    const char *data
) {
    if (mount(src, dst, fstype, flags, data) != 0) {
        int err = errno;
        die_msg(
            "mount(src=%s, dst=%s, type=%s, flags=0x%lx) failed: %s (errno=%d)",
            src != NULL ? src : "NULL",
            dst != NULL ? dst : "NULL",
            fstype != NULL ? fstype : "NULL",
            flags,
            strerror(err),
            err
        );
    }
}

static void bind_mount_ro(const char *src, const char *dst, bool noexec) {
    checked_mount(src, dst, NULL, MS_BIND, NULL);
    unsigned long remount_flags = MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV;
    if (noexec) {
        remount_flags |= MS_NOEXEC;
    }
    checked_mount(NULL, dst, NULL, remount_flags, NULL);
}

static void attach_ro_mount_from_fd(
    int tree_fd,
    int orig_dir_fd,
    const char *dst,
    bool noexec,
    const char *label
) {
    if (tree_fd >= 0) {
        /* Production Mode 1: attach kernel-detached mount directly with no
         * pathname resolution for the host-side mount source (destination
         * lookup is strictly confined to the private namespace-local staging root).
         */
        if (syscall(SYS_move_mount, tree_fd, "", AT_FDCWD, dst, MOVE_MOUNT_F_EMPTY_PATH) != 0) {
            die_errno(label);
        }
        unsigned long remount_flags = MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV;
        if (noexec) {
            remount_flags |= MS_NOEXEC;
        }
        checked_mount(NULL, dst, NULL, remount_flags, NULL);
    } else {
        /* Test-only unprivileged CLONE_NEWUSER mode: resolve the live kernel
         * d_path() of the already-open directory descriptor via readlink on
         * /proc/self/fd/<fd>, bind-mount it RO, and caller revalidates
         * (st_dev, st_ino) on `dst` immediately afterward.
         */
        char fd_link[64];
        char resolved[PATH_MAX];
        format_proc_fd_path(fd_link, sizeof(fd_link), orig_dir_fd);
        ssize_t n = readlink(fd_link, resolved, sizeof(resolved) - 1);
        if (n < 0) {
            die_errno(label);
        }
        if ((size_t)n >= sizeof(resolved) - 1) {
            die_msg("%s live d_path exceeds PATH_MAX", label);
        }
        resolved[n] = '\0';
        bind_mount_ro(resolved, dst, noexec);
    }
}

static void verify_dir_identity_fd(
    int fd,
    uint64_t expected_dev,
    uint64_t expected_ino,
    bool require_root_owner,
    bool require_no_write_bits,
    const char *label
) {
    struct stat st;
    if (fstat(fd, &st) != 0) {
        die_errno(label);
    }
    if (!S_ISDIR(st.st_mode)) {
        die_msg("%s fd %d is not a directory", label, fd);
    }
    if ((uint64_t)st.st_dev != expected_dev || (uint64_t)st.st_ino != expected_ino) {
        die_msg(
            "%s fd identity mismatch: expected (%llu, %llu), got (%llu, %llu)",
            label,
            (unsigned long long)expected_dev,
            (unsigned long long)expected_ino,
            (unsigned long long)st.st_dev,
            (unsigned long long)st.st_ino
        );
    }
    if (require_root_owner && st.st_uid != 0) {
        die_msg("%s requires uid 0 in privileged mode (got uid %u)", label, (unsigned)st.st_uid);
    }
    if (require_root_owner && (st.st_mode & 0022) != 0) {
        die_msg("%s has forbidden group/world write bits (got mode 0%o)", label, (unsigned)(st.st_mode & 07777));
    }
    if (require_no_write_bits && (st.st_mode & 0222) != 0) {
        die_msg("%s must have zero write bits (got mode 0%o)", label, (unsigned)(st.st_mode & 07777));
    }
}

static void verify_dir_identity_path(
    const char *path,
    uint64_t expected_dev,
    uint64_t expected_ino,
    bool require_root_owner,
    const char *label
) {
    struct stat st;
    if (lstat(path, &st) != 0) {
        die_errno(label);
    }
    if (!S_ISDIR(st.st_mode)) {
        die_msg("%s mounted path %s is not a directory", label, path);
    }
    if ((uint64_t)st.st_dev != expected_dev || (uint64_t)st.st_ino != expected_ino) {
        die_msg(
            "%s mounted identity mismatch at %s: expected (%llu, %llu), got (%llu, %llu)",
            label,
            path,
            (unsigned long long)expected_dev,
            (unsigned long long)expected_ino,
            (unsigned long long)st.st_dev,
            (unsigned long long)st.st_ino
        );
    }
    if (require_root_owner && st.st_uid != 0) {
        die_msg("%s mounted path %s requires uid 0 (got uid %u)", label, path, (unsigned)st.st_uid);
    }
    if (require_root_owner && (st.st_mode & 0022) != 0) {
        die_msg(
            "%s mounted path %s has forbidden group/world write bits (got mode 0%o)",
            label,
            path,
            (unsigned)(st.st_mode & 07777)
        );
    }
}

static void validate_python_src_dir_recursive(
    int dir_fd,
    bool require_root_owner,
    unsigned int depth,
    size_t *entry_count,
    bool *found_worker,
    const char *rel_prefix
) {
    if (depth > VESTARA_MAX_PYSRC_DEPTH) {
        die_msg("python_src tree exceeds maximum recursion depth (%u)", VESTARA_MAX_PYSRC_DEPTH);
    }

    int dup_fd = fcntl(dir_fd, F_DUPFD_CLOEXEC, 0);
    if (dup_fd < 0) {
        die_errno("fcntl(F_DUPFD_CLOEXEC, python_src)");
    }
    DIR *dir_stream = fdopendir(dup_fd);
    if (dir_stream == NULL) {
        int saved_err = errno;
        (void)close(dup_fd);
        errno = saved_err;
        die_errno("fdopendir(python_src)");
    }
    rewinddir(dir_stream);

    for (;;) {
        errno = 0;
        struct dirent *ent = readdir(dir_stream);
        if (ent == NULL) {
            if (errno != 0) {
                int saved_err = errno;
                (void)closedir(dir_stream);
                errno = saved_err;
                die_errno("readdir(python_src)");
            }
            break;
        }
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        (*entry_count)++;
        if (*entry_count > VESTARA_MAX_PYSRC_ENTRIES) {
            (void)closedir(dir_stream);
            die_msg("python_src tree exceeds maximum entry count (%u)", VESTARA_MAX_PYSRC_ENTRIES);
        }

        char child_rel[PATH_MAX];
        int rn;
        if (rel_prefix[0] == '\0') {
            rn = snprintf(child_rel, sizeof(child_rel), "%s", ent->d_name);
        } else {
            rn = snprintf(child_rel, sizeof(child_rel), "%s/%s", rel_prefix, ent->d_name);
        }
        if (rn < 0 || (size_t)rn >= sizeof(child_rel)) {
            (void)closedir(dir_stream);
            die_msg("python_src relative path overflow under %s", rel_prefix);
        }

        struct stat est;
        if (fstatat(dir_fd, ent->d_name, &est, AT_SYMLINK_NOFOLLOW) != 0) {
            int saved_err = errno;
            (void)closedir(dir_stream);
            errno = saved_err;
            die_errno("fstatat(python_src)");
        }

        if (S_ISLNK(est.st_mode)) {
            (void)closedir(dir_stream);
            die_msg("symlink rejected inside trusted python_src tree: %s", child_rel);
        } else if (S_ISDIR(est.st_mode)) {
            int child_fd = openat(
                dir_fd,
                ent->d_name,
                O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
            );
            if (child_fd < 0) {
                int saved_err = errno;
                (void)closedir(dir_stream);
                errno = saved_err;
                die_errno("openat(python_src subdir)");
            }
            struct stat cst;
            if (fstat(child_fd, &cst) != 0) {
                int saved_err = errno;
                (void)close(child_fd);
                (void)closedir(dir_stream);
                errno = saved_err;
                die_errno("fstat(python_src subdir)");
            }
            if (!S_ISDIR(cst.st_mode)) {
                (void)close(child_fd);
                (void)closedir(dir_stream);
                die_msg("python_src entry %s changed from directory", child_rel);
            }
            if (require_root_owner) {
                if (cst.st_uid != 0) {
                    (void)close(child_fd);
                    (void)closedir(dir_stream);
                    die_msg(
                        "python_src directory %s requires uid 0 (got uid %u)",
                        child_rel,
                        (unsigned)cst.st_uid
                    );
                }
                if ((cst.st_mode & 0022) != 0) {
                    (void)close(child_fd);
                    (void)closedir(dir_stream);
                    die_msg(
                        "python_src directory %s has forbidden group/world write bits (mode=0%o)",
                        child_rel,
                        (unsigned)(cst.st_mode & 07777)
                    );
                }
            } else if ((cst.st_mode & 0002) != 0) {
                (void)close(child_fd);
                (void)closedir(dir_stream);
                die_msg(
                    "python_src directory %s has forbidden world write bit (mode=0%o)",
                    child_rel,
                    (unsigned)(cst.st_mode & 07777)
                );
            }
            validate_python_src_dir_recursive(
                child_fd,
                require_root_owner,
                depth + 1U,
                entry_count,
                found_worker,
                child_rel
            );
            (void)close(child_fd);
        } else if (S_ISREG(est.st_mode)) {
            if (require_root_owner) {
                if (est.st_uid != 0) {
                    (void)closedir(dir_stream);
                    die_msg(
                        "python_src file %s requires uid 0 (got uid %u)",
                        child_rel,
                        (unsigned)est.st_uid
                    );
                }
                if ((est.st_mode & 0022) != 0) {
                    (void)closedir(dir_stream);
                    die_msg(
                        "python_src file %s has forbidden group/world write bits (mode=0%o)",
                        child_rel,
                        (unsigned)(est.st_mode & 07777)
                    );
                }
            } else if ((est.st_mode & 0002) != 0) {
                (void)closedir(dir_stream);
                die_msg(
                    "python_src file %s has forbidden world write bit (mode=0%o)",
                    child_rel,
                    (unsigned)(est.st_mode & 07777)
                );
            }
            if (strcmp(child_rel, VESTARA_WORKER_REL_PATH) == 0) {
                *found_worker = true;
            }
        } else {
            (void)closedir(dir_stream);
            die_msg("non-regular/non-directory entry rejected in python_src tree: %s", child_rel);
        }
    }

    (void)closedir(dir_stream);
}

static void validate_python_src_tree_fd(int root_fd, bool require_root_owner) {
    struct stat root_st;
    if (fstat(root_fd, &root_st) != 0) {
        die_errno("fstat(python_src root)");
    }
    if (!S_ISDIR(root_st.st_mode)) {
        die_msg("python_src fd %d is not a directory", root_fd);
    }
    if (require_root_owner) {
        if (root_st.st_uid != 0) {
            die_msg("python_src root requires uid 0 (got uid %u)", (unsigned)root_st.st_uid);
        }
        if ((root_st.st_mode & 0022) != 0) {
            die_msg(
                "python_src root has forbidden group/world write bits (mode=0%o)",
                (unsigned)(root_st.st_mode & 07777)
            );
        }
    } else if ((root_st.st_mode & 0002) != 0) {
        die_msg(
            "python_src root has forbidden world write bit (mode=0%o)",
            (unsigned)(root_st.st_mode & 07777)
        );
    }

    size_t entry_count = 0;
    bool found_worker = false;
    validate_python_src_dir_recursive(
        root_fd,
        require_root_owner,
        0U,
        &entry_count,
        &found_worker,
        ""
    );
    if (!found_worker) {
        die_msg("python_src tree missing required worker script: %s", VESTARA_WORKER_REL_PATH);
    }
}

static void mirror_usrmerge_dir_or_link(
    const char *host_path,
    const char *new_root,
    const char *rel_name,
    const char *expected_target
) {
    struct stat st;
    char dst[PATH_MAX];
    join_path(dst, sizeof(dst), new_root, rel_name);

    if (lstat(host_path, &st) != 0) {
        if (errno == ENOENT) {
            return;
        }
        die_errno(host_path);
    }

    if (S_ISLNK(st.st_mode)) {
        if (symlink(expected_target, dst) != 0) {
            die_errno(dst);
        }
    } else if (S_ISDIR(st.st_mode)) {
        checked_mkdir(dst, 0755);
        bind_mount_ro(host_path, dst, false);
    } else {
        die_msg("unexpected non-dir/non-symlink host entry: %s", host_path);
    }
}

static const char *select_private_stage_mountpoint(void) {
    /* Mount a private namespace-local tmpfs on an existing host directory
     * (preferring root-owned 0755 /mnt or /srv, falling back to /tmp). Because
     * the mount namespace is already MS_REC|MS_PRIVATE, this mount is strictly
     * invisible to the host and cannot be renamed or replaced by any host user.
     */
    static const char *const candidates[3] = {"/mnt", "/srv", "/tmp"};
    for (size_t i = 0; i < 3; i++) {
        struct stat st;
        if (lstat(candidates[i], &st) == 0 && S_ISDIR(st.st_mode)) {
            return candidates[i];
        }
    }
    die_msg("no suitable mountpoint directory (/mnt, /srv, /tmp) found for private staging root");
}

static void drop_bounding_and_ambient_caps(void) {
    for (unsigned long cap = 0; cap < 64UL; cap++) {
        if (prctl(PR_CAPBSET_DROP, cap, 0UL, 0UL, 0UL) != 0) {
            if (errno == EINVAL) {
                break;
            }
            die_errno("prctl(PR_CAPBSET_DROP)");
        }
    }
    if (prctl(PR_CAP_AMBIENT, (unsigned long)PR_CAP_AMBIENT_CLEAR_ALL, 0UL, 0UL, 0UL) != 0) {
        if (errno != EINVAL) {
            die_errno("prctl(PR_CAP_AMBIENT_CLEAR_ALL)");
        }
    }
}

static void clear_caps_and_lockdown(void) {
    vestara_cap_header_t hdr;
    vestara_cap_data_t data[2];
    hdr.version = VESTARA_CAP_VERSION_3;
    hdr.pid = 0;
    memset(data, 0, sizeof(data));

    if (syscall(SYS_capset, &hdr, data) != 0) {
        die_errno("capset(0)");
    }
    if (prctl(PR_SET_NO_NEW_PRIVS, 1UL, 0UL, 0UL, 0UL) != 0) {
        die_errno("prctl(PR_SET_NO_NEW_PRIVS)");
    }
    if (prctl(PR_SET_DUMPABLE, 0UL, 0UL, 0UL, 0UL) != 0) {
        die_errno("prctl(PR_SET_DUMPABLE)");
    }
}

static void set_strict_rlimit(int resource, rlim_t value, const char *name) {
    struct rlimit rl;
    rl.rlim_cur = value;
    rl.rlim_max = value;
    if (setrlimit(resource, &rl) != 0) {
        die_errno(name);
    }
}

static void validate_inherited_fds_and_close_extra(int response_fd) {
    /* Verify fd 0 is readable (O_RDONLY) and fd 2 + response_fd are writable. */
    int fl0 = fcntl(0, F_GETFL);
    if (fl0 < 0 || (fl0 & O_ACCMODE) != O_RDONLY) {
        die_msg("fd 0 must be a valid O_RDONLY descriptor");
    }
    int fl2 = fcntl(2, F_GETFL);
    if (fl2 < 0 || ((fl2 & O_ACCMODE) != O_WRONLY && (fl2 & O_ACCMODE) != O_RDWR)) {
        die_msg("fd 2 must be a valid writable descriptor");
    }
    int fl_resp = fcntl(response_fd, F_GETFL);
    if (fl_resp < 0 || ((fl_resp & O_ACCMODE) != O_WRONLY && (fl_resp & O_ACCMODE) != O_RDWR)) {
        die_msg("response fd %d must be a valid writable descriptor", response_fd);
    }

    /* Relocate response_fd onto canonical fd 3 before closing fds >= 4. */
    if (response_fd != 3) {
        if (dup2(response_fd, 3) < 0) {
            die_errno("dup2(response_fd, 3)");
        }
        (void)close(response_fd);
    }

    /* Bind fd 1 strictly to sandboxed /dev/null (O_WRONLY). */
    int dn = open("/dev/null", O_WRONLY | O_CLOEXEC);
    if (dn < 0) {
        die_errno("open(/dev/null)");
    }
    if (dn != 1) {
        if (dup2(dn, 1) < 0) {
            die_errno("dup2(/dev/null, 1)");
        }
        (void)close(dn);
    } else {
        int fd1_flags = fcntl(1, F_GETFD);
        if (fd1_flags < 0 || fcntl(1, F_SETFD, fd1_flags & ~FD_CLOEXEC) < 0) {
            die_errno("fcntl(1, F_SETFD)");
        }
    }

    /* Ensure fds 0, 1, 2, 3 survive execve (no FD_CLOEXEC). */
    for (int fd = 0; fd <= 3; fd++) {
        int flags = fcntl(fd, F_GETFD);
        if (flags < 0) {
            die_errno("fcntl(F_GETFD)");
        }
        if ((flags & FD_CLOEXEC) != 0) {
            if (fcntl(fd, F_SETFD, flags & ~FD_CLOEXEC) < 0) {
                die_errno("fcntl(F_SETFD)");
            }
        }
    }

    /* Close all descriptors >= 4 atomically via close_range(4, ~0U, 0),
     * including snap_fd, shim_fd, python_src_fd, launcher_fd, and original response_fd.
     */
    if (syscall(SYS_close_range, 4U, ~0U, 0U) != 0) {
        if (errno != ENOSYS) {
            die_errno("close_range(4, ~0U, 0)");
        }
        long max_fd = sysconf(_SC_OPEN_MAX);
        if (max_fd < 1024L || max_fd > 1048576L) {
            max_fd = 4096L;
        }
        for (int fd = 4; fd < (int)max_fd; fd++) {
            (void)close(fd);
        }
    }
}

static void setup_pivot_root_and_exec(const launcher_config_t *cfg) __attribute__((noreturn));

static void setup_pivot_root_and_exec(const launcher_config_t *cfg) {
    /* Kill PID 1 immediately if the launcher parent dies unexpectedly. */
    (void)prctl(PR_SET_PDEATHSIG, (unsigned long)SIGKILL, 0UL, 0UL, 0UL);

    if (getpid() != 1) {
        die_msg("expected PID 1 inside new PID namespace, got %d", (int)getpid());
    }

    /* Revalidate anchored directory descriptors BEFORE any mount operations. */
    bool is_priv = (cfg->mode == MODE_PRIVILEGED);
    verify_dir_identity_fd(
        cfg->snap_fd,
        cfg->snap_dev,
        cfg->snap_ino,
        is_priv,
        true,
        "snap_fd(pre_mount)"
    );
    verify_dir_identity_fd(
        cfg->shim_fd,
        cfg->shim_dev,
        cfg->shim_ino,
        is_priv,
        false,
        "shim_fd(pre_mount)"
    );
    verify_dir_identity_fd(
        cfg->python_src_fd,
        cfg->python_src_dev,
        cfg->python_src_ino,
        is_priv,
        false,
        "python_src_fd(pre_mount)"
    );

    /* Isolate mount propagation before creating any mounts. */
    checked_mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL);

    /* Isolate UTS hostname & domainname. */
    if (sethostname(VESTARA_SANDBOX_HOSTNAME, strlen(VESTARA_SANDBOX_HOSTNAME)) != 0) {
        die_errno("sethostname");
    }
    if (setdomainname(VESTARA_SANDBOX_HOSTNAME, strlen(VESTARA_SANDBOX_HOSTNAME)) != 0) {
        die_errno("setdomainname");
    }

    /* Create a private, host-invisible tmpfs staging parent and nested newroot
     * tmpfs so pivot_root never touches or trusts any host-writable directory.
     */
    const char *stage_base = select_private_stage_mountpoint();
    checked_mount("tmpfs", stage_base, "tmpfs", MS_NOSUID | MS_NODEV, "size=4m,mode=0700");

    char new_root[PATH_MAX];
    join_path(new_root, sizeof(new_root), stage_base, "newroot");
    checked_mkdir(new_root, 0755);
    checked_mount("tmpfs", new_root, "tmpfs", MS_NOSUID | MS_NODEV, "size=16m,mode=0755");

    char p_usr[PATH_MAX];
    char p_etc[PATH_MAX];
    char p_dev[PATH_MAX];
    char p_proc[PATH_MAX];
    char p_proc_stage[PATH_MAX];
    char p_proc_1[PATH_MAX];
    char p_proc_self[PATH_MAX];
    char p_proc_stage_1[PATH_MAX];
    char p_opt[PATH_MAX];
    char p_opt_v[PATH_MAX];
    char p_opt_src[PATH_MAX];
    char p_opt_shim[PATH_MAX];
    char p_snap[PATH_MAX];
    char p_old_root[PATH_MAX];

    join_path(p_usr, sizeof(p_usr), new_root, "usr");
    join_path(p_etc, sizeof(p_etc), new_root, "etc");
    join_path(p_dev, sizeof(p_dev), new_root, "dev");
    join_path(p_proc, sizeof(p_proc), new_root, "proc");
    join_path(p_proc_stage, sizeof(p_proc_stage), new_root, "proc_stage");
    join_path(p_opt, sizeof(p_opt), new_root, "opt");
    join_path(p_opt_v, sizeof(p_opt_v), new_root, "opt/vestara");
    join_path(p_opt_src, sizeof(p_opt_src), new_root, "opt/vestara/src");
    join_path(p_opt_shim, sizeof(p_opt_shim), new_root, "opt/vestara/shim");
    join_path(p_snap, sizeof(p_snap), new_root, "snap");
    join_path(p_old_root, sizeof(p_old_root), new_root, "old_root");

    checked_mkdir(p_usr, 0755);
    checked_mkdir(p_etc, 0755);
    checked_mkdir(p_dev, 0755);
    checked_mkdir(p_proc, 0755);
    checked_mkdir(p_proc_stage, 0755);
    checked_mkdir(p_opt, 0755);
    checked_mkdir(p_opt_v, 0755);
    checked_mkdir(p_opt_src, 0755);
    checked_mkdir(p_opt_shim, 0755);
    checked_mkdir(p_snap, 0555);
    checked_mkdir(p_old_root, 0700);

    /* Bind-mount /usr (RO, executable allowed for python3 & shared libraries). */
    bind_mount_ro("/usr", p_usr, false);
    mirror_usrmerge_dir_or_link("/lib", new_root, "lib", "usr/lib");
    mirror_usrmerge_dir_or_link("/lib64", new_root, "lib64", "usr/lib64");
    mirror_usrmerge_dir_or_link("/bin", new_root, "bin", "usr/bin");

    /* Bind-mount /etc/ld.so.cache RO if present so ld-linux resolves libraries cleanly. */
    struct stat ldcache_st;
    if (stat("/etc/ld.so.cache", &ldcache_st) == 0 && S_ISREG(ldcache_st.st_mode)) {
        char p_ldcache[PATH_MAX];
        join_path(p_ldcache, sizeof(p_ldcache), p_etc, "ld.so.cache");
        checked_touch_empty(p_ldcache, 0444);
        bind_mount_ro("/etc/ld.so.cache", p_ldcache, true);
    }

    /* Descriptor-anchored mounts:
     * - Production Mode 1: attaches detached open_tree(OPEN_TREE_CLONE) mounts
     *   via move_mount(MOVE_MOUNT_F_EMPTY_PATH) with no pathname resolution for
     *   the host-side mount source (destination lookup is strictly confined to
     *   the private namespace-local tmpfs staging root).
     * - Test-only userns mode: resolves live d_path via readlink(/proc/self/fd/<fd>)
     *   and immediately revalidates (st_dev, st_ino) on the mounted target.
     */
    attach_ro_mount_from_fd(
        cfg->python_src_tree_fd,
        cfg->python_src_fd,
        p_opt_src,
        true,
        "mount(python_src)"
    );
    attach_ro_mount_from_fd(
        cfg->shim_tree_fd,
        cfg->shim_fd,
        p_opt_shim,
        false,
        "mount(shim)"
    );
    attach_ro_mount_from_fd(
        cfg->snap_tree_fd,
        cfg->snap_fd,
        p_snap,
        true,
        "mount(snap)"
    );

    /* Revalidate mounted target identities immediately after bind-mounting. */
    verify_dir_identity_path(p_snap, cfg->snap_dev, cfg->snap_ino, is_priv, "snap(post_mount)");
    verify_dir_identity_path(p_opt_shim, cfg->shim_dev, cfg->shim_ino, is_priv, "shim(post_mount)");
    verify_dir_identity_path(
        p_opt_src,
        cfg->python_src_dev,
        cfg->python_src_ino,
        is_priv,
        "python_src(post_mount)"
    );

    /* Minimal /dev exposing strictly /dev/null and /dev/urandom. */
    checked_mount("tmpfs", p_dev, "tmpfs", MS_NOSUID | MS_NOEXEC, "size=64k,mode=0755");
    {
        static const char *const dev_nodes[2] = {"null", "urandom"};
        for (size_t i = 0; i < 2; i++) {
            char src_dev[64];
            char dst_dev[PATH_MAX];
            int sn = snprintf(src_dev, sizeof(src_dev), "/dev/%s", dev_nodes[i]);
            if (sn < 0 || (size_t)sn >= sizeof(src_dev)) {
                die_msg("dev path overflow");
            }
            join_path(dst_dev, sizeof(dst_dev), p_dev, dev_nodes[i]);
            checked_touch_empty(dst_dev, 0444);
            checked_mount(src_dev, dst_dev, NULL, MS_BIND, NULL);
            unsigned long dev_flags = MS_BIND | MS_REMOUNT | MS_NOSUID | MS_NOEXEC;
            if (strcmp(dev_nodes[i], "urandom") == 0) {
                dev_flags |= MS_RDONLY;
            }
            checked_mount(NULL, dst_dev, NULL, dev_flags, NULL);
        }
    }
    checked_mount(NULL, p_dev, NULL, MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NOEXEC, NULL);

    /* Allowlist-only /proc: mount fresh PID-namespaced proc at /proc_stage,
     * bind-mount ONLY /proc_stage/1 onto tmpfs /proc/1 + symlink /proc/self -> 1,
     * then unmount and remove /proc_stage after pivot_root.
     */
    checked_mount(
        "proc",
        p_proc_stage,
        "proc",
        MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC,
        NULL
    );
    checked_mount(
        "tmpfs",
        p_proc,
        "tmpfs",
        MS_NOSUID | MS_NODEV | MS_NOEXEC,
        "size=64k,mode=0755"
    );
    join_path(p_proc_1, sizeof(p_proc_1), p_proc, "1");
    join_path(p_proc_self, sizeof(p_proc_self), p_proc, "self");
    join_path(p_proc_stage_1, sizeof(p_proc_stage_1), p_proc_stage, "1");

    checked_mkdir(p_proc_1, 0555);
    if (symlink("1", p_proc_self) != 0) {
        die_errno("symlink(/proc/self -> 1)");
    }
    bind_mount_ro(p_proc_stage_1, p_proc_1, true);
    checked_mount(
        NULL,
        p_proc,
        NULL,
        MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC,
        NULL
    );

    /* pivot_root into minimal rootfs and detach host root + staging proc. */
    if (syscall(SYS_pivot_root, new_root, p_old_root) != 0) {
        die_errno("pivot_root");
    }
    if (chdir("/") != 0) {
        die_errno("chdir(/)");
    }
    if (umount2("/old_root", MNT_DETACH) != 0) {
        die_errno("umount2(/old_root)");
    }
    if (rmdir("/old_root") != 0) {
        die_errno("rmdir(/old_root)");
    }
    if (umount2("/proc_stage", MNT_DETACH) != 0) {
        die_errno("umount2(/proc_stage)");
    }
    if (rmdir("/proc_stage") != 0) {
        die_errno("rmdir(/proc_stage)");
    }

    /* Freeze root tmpfs itself read-only. */
    checked_mount(NULL, "/", NULL, MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);

    /* Final post-pivot_root revalidation of /snap, /opt/vestara/shim, and /opt/vestara/src. */
    verify_dir_identity_path("/snap", cfg->snap_dev, cfg->snap_ino, is_priv, "snap(post_pivot)");
    verify_dir_identity_path(
        "/opt/vestara/shim",
        cfg->shim_dev,
        cfg->shim_ino,
        is_priv,
        "shim(post_pivot)"
    );
    verify_dir_identity_path(
        "/opt/vestara/src",
        cfg->python_src_dev,
        cfg->python_src_ino,
        is_priv,
        "python_src(post_pivot)"
    );
    if (is_priv) {
        int mounted_pysrc_fd = open("/opt/vestara/src", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (mounted_pysrc_fd < 0) {
            die_errno("open(/opt/vestara/src, post_pivot)");
        }
        validate_python_src_tree_fd(mounted_pysrc_fd, true);
        (void)close(mounted_pysrc_fd);
    }

    /* Validate inherited fds, relocate response fd to fd 3, bind fd 1 to /dev/null,
     * and close all fds >= 4 (including snap_fd, shim_fd, python_src_fd).
     */
    validate_inherited_fds_and_close_extra(cfg->response_fd);

    /* Verified capability & privilege drop sequence (Debian 13 kernel 6.12). */
    drop_bounding_and_ambient_caps();

    if (cfg->mode == MODE_PRIVILEGED) {
        if (setgroups(0, NULL) != 0) {
            die_errno("setgroups(0, NULL)");
        }
        gid_t tg = (gid_t)cfg->target_gid;
        uid_t tu = (uid_t)cfg->target_uid;
        if (setresgid(tg, tg, tg) != 0) {
            die_errno("setresgid");
        }
        if (setresuid(tu, tu, tu) != 0) {
            die_errno("setresuid");
        }
        if (getuid() != tu || geteuid() != tu || getgid() != tg || getegid() != tg) {
            die_msg("privilege drop verification failed");
        }
        if (getuid() == 0 || geteuid() == 0 || getgid() == 0 || getegid() == 0) {
            die_msg("refusing to continue with root UID/GID in privileged mode");
        }
    }

    clear_caps_and_lockdown();

    /* Re-apply PR_SET_PDEATHSIG(SIGKILL) strictly AFTER UID/GID drop and
     * PR_SET_DUMPABLE=0 because Linux commit_creds() clears current->pdeath_signal
     * on credential transitions (F6). Verify via PR_GET_PDEATHSIG before execve().
     */
    if (prctl(PR_SET_PDEATHSIG, (unsigned long)SIGKILL, 0UL, 0UL, 0UL) != 0) {
        die_errno("prctl(PR_SET_PDEATHSIG, SIGKILL)");
    }
    {
        int pdeath_sig = 0;
        if (prctl(PR_GET_PDEATHSIG, (unsigned long)&pdeath_sig, 0UL, 0UL, 0UL) != 0) {
            die_errno("prctl(PR_GET_PDEATHSIG)");
        }
        if (pdeath_sig != SIGKILL) {
            die_msg("PR_GET_PDEATHSIG verification failed (got %d, expected %d)", pdeath_sig, SIGKILL);
        }
    }

    /* Enforce resource limits immediately prior to execve(). */
    set_strict_rlimit(RLIMIT_CORE, 0, "setrlimit(RLIMIT_CORE)");
    set_strict_rlimit(RLIMIT_FSIZE, 0, "setrlimit(RLIMIT_FSIZE)");
    set_strict_rlimit(RLIMIT_CPU, (rlim_t)cfg->rlimit_cpu, "setrlimit(RLIMIT_CPU)");
    set_strict_rlimit(RLIMIT_NOFILE, (rlim_t)cfg->rlimit_nofile, "setrlimit(RLIMIT_NOFILE)");
    set_strict_rlimit(RLIMIT_AS, (rlim_t)cfg->rlimit_as, "setrlimit(RLIMIT_AS)");

    /* Hardcoded isolated Python worker invocation with sanitized environment. */
    char *const worker_argv[] = {
        (char *)VESTARA_PYTHON_BIN,
        (char *)"-I",
        (char *)"-B",
        (char *)"-u",
        (char *)VESTARA_WORKER_SCRIPT,
        NULL
    };
    char *const worker_envp[] = {
        (char *)"LC_ALL=C.UTF-8",
        (char *)"LANG=C.UTF-8",
        (char *)"PYTHONNOUSERSITE=1",
        (char *)"PYTHONDONTWRITEBYTECODE=1",
        (char *)"HOME=/nonexistent",
        (char *)"TMPDIR=/nonexistent",
        NULL
    };

    execve(VESTARA_PYTHON_BIN, worker_argv, worker_envp);
    die_errno("execve(/usr/bin/python3)");
}

static void parse_args(int argc, char **argv, launcher_config_t *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->target_uid = VESTARA_DEFAULT_UID;
    cfg->target_gid = VESTARA_DEFAULT_GID;
    cfg->response_fd = 3;
    cfg->snap_tree_fd = -1;
    cfg->shim_tree_fd = -1;
    cfg->python_src_tree_fd = -1;

    for (int i = 1; i < argc; i++) {
        const char *flag = argv[i];
        if (i + 1 >= argc) {
            die_msg("missing value for argument: %s", flag);
        }
        const char *val = argv[++i];
        if (strcmp(flag, "--snap-fd") == 0) {
            if (!parse_fd_ge4(val, &cfg->snap_fd)) {
                die_msg("invalid --snap-fd (must be >= 4): %s", val);
            }
            cfg->has_snap_fd = true;
        } else if (strcmp(flag, "--snap-dev") == 0) {
            if (!parse_u64(val, &cfg->snap_dev)) {
                die_msg("invalid --snap-dev: %s", val);
            }
            cfg->has_snap_dev = true;
        } else if (strcmp(flag, "--snap-ino") == 0) {
            if (!parse_u64(val, &cfg->snap_ino)) {
                die_msg("invalid --snap-ino: %s", val);
            }
            cfg->has_snap_ino = true;
        } else if (strcmp(flag, "--shim-fd") == 0) {
            if (!parse_fd_ge4(val, &cfg->shim_fd)) {
                die_msg("invalid --shim-fd (must be >= 4): %s", val);
            }
            cfg->has_shim_fd = true;
        } else if (strcmp(flag, "--shim-dev") == 0) {
            if (!parse_u64(val, &cfg->shim_dev)) {
                die_msg("invalid --shim-dev: %s", val);
            }
            cfg->has_shim_dev = true;
        } else if (strcmp(flag, "--shim-ino") == 0) {
            if (!parse_u64(val, &cfg->shim_ino)) {
                die_msg("invalid --shim-ino: %s", val);
            }
            cfg->has_shim_ino = true;
        } else if (strcmp(flag, "--python-src-fd") == 0) {
            if (!parse_fd_ge4(val, &cfg->python_src_fd)) {
                die_msg("invalid --python-src-fd (must be >= 4): %s", val);
            }
            cfg->has_python_src_fd = true;
        } else if (strcmp(flag, "--python-src-dev") == 0) {
            if (!parse_u64(val, &cfg->python_src_dev)) {
                die_msg("invalid --python-src-dev: %s", val);
            }
            cfg->has_python_src_dev = true;
        } else if (strcmp(flag, "--python-src-ino") == 0) {
            if (!parse_u64(val, &cfg->python_src_ino)) {
                die_msg("invalid --python-src-ino: %s", val);
            }
            cfg->has_python_src_ino = true;
        } else if (strcmp(flag, "--rlimit-as") == 0) {
            if (!parse_u64(val, &cfg->rlimit_as)) {
                die_msg("invalid --rlimit-as: %s", val);
            }
            cfg->has_rlimit_as = true;
        } else if (strcmp(flag, "--rlimit-cpu") == 0) {
            if (!parse_u64(val, &cfg->rlimit_cpu)) {
                die_msg("invalid --rlimit-cpu: %s", val);
            }
            cfg->has_rlimit_cpu = true;
        } else if (strcmp(flag, "--rlimit-nofile") == 0) {
            if (!parse_u64(val, &cfg->rlimit_nofile)) {
                die_msg("invalid --rlimit-nofile: %s", val);
            }
            cfg->has_rlimit_nofile = true;
        } else if (strcmp(flag, "--mode") == 0) {
            if (strcmp(val, "privileged") == 0) {
                cfg->mode = MODE_PRIVILEGED;
            } else if (strcmp(val, "userns-test") == 0) {
                cfg->mode = MODE_USERNS_TEST;
            } else {
                die_msg("invalid --mode (expected privileged or userns-test): %s", val);
            }
        } else if (strcmp(flag, "--uid") == 0) {
            uint64_t tmp = 0;
            if (!parse_u64(val, &tmp) || tmp == 0 || tmp > (uint64_t)UINT32_MAX) {
                die_msg("invalid --uid (must be in [1, UINT32_MAX]): %s", val);
            }
            cfg->target_uid = (uint32_t)tmp;
        } else if (strcmp(flag, "--gid") == 0) {
            uint64_t tmp = 0;
            if (!parse_u64(val, &tmp) || tmp == 0 || tmp > (uint64_t)UINT32_MAX) {
                die_msg("invalid --gid (must be in [1, UINT32_MAX]): %s", val);
            }
            cfg->target_gid = (uint32_t)tmp;
        } else if (strcmp(flag, "--response-fd") == 0) {
            uint64_t tmp = 0;
            if (!parse_u64(val, &tmp) || tmp < 3ULL || tmp > 1048576ULL) {
                die_msg("invalid --response-fd (must be in [3, 1048576]): %s", val);
            }
            cfg->response_fd = (int)tmp;
        } else {
            die_msg("unknown argument: %s", flag);
        }
    }

    if (!cfg->has_snap_fd || !cfg->has_snap_dev || !cfg->has_snap_ino ||
        !cfg->has_shim_fd || !cfg->has_shim_dev || !cfg->has_shim_ino ||
        !cfg->has_python_src_fd || !cfg->has_python_src_dev || !cfg->has_python_src_ino) {
        die_msg("missing required descriptor arguments (--snap-fd/dev/ino, --shim-fd/dev/ino, --python-src-fd/dev/ino)");
    }
    if (cfg->snap_fd == cfg->shim_fd ||
        cfg->snap_fd == cfg->python_src_fd ||
        cfg->shim_fd == cfg->python_src_fd ||
        cfg->snap_fd == cfg->response_fd ||
        cfg->shim_fd == cfg->response_fd ||
        cfg->python_src_fd == cfg->response_fd) {
        die_msg("duplicate descriptor numbers supplied to launcher");
    }
    if (!cfg->has_rlimit_as ||
        cfg->rlimit_as < VESTARA_MIN_RLIMIT_AS ||
        cfg->rlimit_as > VESTARA_MAX_RLIMIT_AS) {
        die_msg("--rlimit-as out of allowed range [%llu, %llu]",
                (unsigned long long)VESTARA_MIN_RLIMIT_AS,
                (unsigned long long)VESTARA_MAX_RLIMIT_AS);
    }
    if (!cfg->has_rlimit_cpu ||
        cfg->rlimit_cpu < VESTARA_MIN_RLIMIT_CPU ||
        cfg->rlimit_cpu > VESTARA_MAX_RLIMIT_CPU) {
        die_msg("--rlimit-cpu out of allowed range [%llu, %llu]",
                (unsigned long long)VESTARA_MIN_RLIMIT_CPU,
                (unsigned long long)VESTARA_MAX_RLIMIT_CPU);
    }
    if (!cfg->has_rlimit_nofile ||
        cfg->rlimit_nofile < VESTARA_MIN_RLIMIT_NOFILE ||
        cfg->rlimit_nofile > VESTARA_MAX_RLIMIT_NOFILE) {
        die_msg("--rlimit-nofile out of allowed range [%llu, %llu]",
                (unsigned long long)VESTARA_MIN_RLIMIT_NOFILE,
                (unsigned long long)VESTARA_MAX_RLIMIT_NOFILE);
    }
    if (cfg->mode == MODE_UNSET) {
        die_msg("--mode is required (privileged or userns-test)");
    }
}

int main(int argc, char **argv) {
    /* Never dump core from launcher or worker. */
    set_strict_rlimit(RLIMIT_CORE, 0, "setrlimit(RLIMIT_CORE)");

    launcher_config_t cfg;
    parse_args(argc, argv, &cfg);

    uid_t orig_uid = geteuid();
    gid_t orig_gid = getegid();

    if (cfg.mode == MODE_PRIVILEGED) {
        if (orig_uid != 0) {
            die_msg("privileged mode requires euid == 0 (got euid=%u)", (unsigned)orig_uid);
        }
        if (cfg.target_uid == 0 || cfg.target_gid == 0) {
            die_msg("privileged mode requires non-zero target uid/gid");
        }
        /* Revalidate anchored directory fds and clone kernel-detached mounts
         * BEFORE unshare(CLONE_NEWNS) so move_mount() inside the private mount
         * namespace never walks any host pathname or triggers cross-mntns EINVAL.
         */
        verify_dir_identity_fd(
            cfg.snap_fd,
            cfg.snap_dev,
            cfg.snap_ino,
            true,
            true,
            "snap_fd(pre_open_tree)"
        );
        verify_dir_identity_fd(
            cfg.shim_fd,
            cfg.shim_dev,
            cfg.shim_ino,
            true,
            false,
            "shim_fd(pre_open_tree)"
        );
        verify_dir_identity_fd(
            cfg.python_src_fd,
            cfg.python_src_dev,
            cfg.python_src_ino,
            true,
            false,
            "python_src_fd(pre_open_tree)"
        );
        validate_python_src_tree_fd(cfg.python_src_fd, true);
        cfg.snap_tree_fd = clone_detached_tree(cfg.snap_fd, "open_tree(snap_fd)");
        cfg.shim_tree_fd = clone_detached_tree(cfg.shim_fd, "open_tree(shim_fd)");
        cfg.python_src_tree_fd = clone_detached_tree(cfg.python_src_fd, "open_tree(python_src_fd)");
    } else if (cfg.mode == MODE_USERNS_TEST) {
        if (orig_uid == 0) {
            die_msg("userns-test mode is strictly forbidden when euid == 0");
        }
        verify_dir_identity_fd(
            cfg.python_src_fd,
            cfg.python_src_dev,
            cfg.python_src_ino,
            false,
            false,
            "python_src_fd(pre_unshare)"
        );
        validate_python_src_tree_fd(cfg.python_src_fd, false);
    }

    int ns_flags = CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS;
    if (cfg.mode == MODE_USERNS_TEST) {
        ns_flags |= CLONE_NEWUSER;
    }

    if (unshare(ns_flags) != 0) {
        die_errno("unshare");
    }

    if (cfg.mode == MODE_USERNS_TEST) {
        char uid_map_buf[64];
        char gid_map_buf[64];
        int un = snprintf(uid_map_buf, sizeof(uid_map_buf), "0 %u 1\n", (unsigned)orig_uid);
        int gn = snprintf(gid_map_buf, sizeof(gid_map_buf), "0 %u 1\n", (unsigned)orig_gid);
        if (un < 0 || (size_t)un >= sizeof(uid_map_buf) ||
            gn < 0 || (size_t)gn >= sizeof(gid_map_buf)) {
            die_msg("uid/gid map formatting overflow");
        }
        write_proc_file("/proc/self/setgroups", "deny\n");
        write_proc_file("/proc/self/uid_map", uid_map_buf);
        write_proc_file("/proc/self/gid_map", gid_map_buf);
    }

    pid_t child = fork();
    if (child < 0) {
        die_errno("fork(pid1)");
    }
    if (child == 0) {
        setup_pivot_root_and_exec(&cfg);
    }

    /* Launcher reaper process: close all inherited pipe & directory fds
     * so EOF reaches parent promptly when PID 1 exits, then mirror exact status.
     */
    (void)close(0);
    (void)close(3);
    if (cfg.response_fd > 3) {
        (void)close(cfg.response_fd);
    }
    (void)syscall(SYS_close_range, 4U, ~0U, 0U);

    int status = 0;
    for (;;) {
        pid_t waited = waitpid(child, &status, 0);
        if (waited < 0) {
            if (errno == EINTR) {
                continue;
            }
            die_errno("waitpid(pid1)");
        }
        break;
    }

    if (WIFEXITED(status)) {
        _exit(WEXITSTATUS(status));
    }
    if (WIFSIGNALED(status)) {
        int sig = WTERMSIG(status);
        (void)signal(sig, SIG_DFL);
        (void)kill(getpid(), sig);
        _exit(128 + sig);
    }
    _exit(126);
}
