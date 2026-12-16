/* SPDX-License-Identifier: GPL-3.0-only
 * Linux5.4 normal-ECC char-MTD adapter. No device discovery or CLI entry.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <errno.h>
#include <fcntl.h>
#include <mtd/mtd-user.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include "mapped_mtd_io.h"

static int rejected(int error) { errno = error; return -1; }
enum { CAPTURE_ACCESS = 1, REPLACE_ACCESS = 2 };
static int invalidate(struct bbb_mtd_adapter *a, int error)
{
    if (a) { memset(a, 0, sizeof(*a)); a->fd = -1; }
    return rejected(error);
}

static int identity(struct bbb_mtd_adapter *a)
{
    struct stat now;
    if (!a || !a->bound || (a->access != CAPTURE_ACCESS && a->access != REPLACE_ACCESS))
        return rejected(ESTALE);
    int flags = fcntl(a->fd, F_GETFL);
    if (flags < 0) return -1;
    if ((flags & O_PATH) || (flags & O_APPEND) ||
        (flags & O_ACCMODE) != (a->access == CAPTURE_ACCESS ? O_RDONLY : O_RDWR))
        return rejected(EACCES);
    if (fstat(a->fd, &now)) return -1;
    const struct stat *old = &a->identity;
    if (!S_ISCHR(now.st_mode) || now.st_nlink != 1 || now.st_uid != 0 ||
        now.st_dev != old->st_dev || now.st_ino != old->st_ino ||
        now.st_rdev != old->st_rdev || now.st_mode != old->st_mode ||
        now.st_uid != old->st_uid || now.st_gid != old->st_gid)
        return rejected(ESTALE);
    return 0;
}
static int geometry(struct bbb_mtd_adapter *a)
{
    struct mtd_info_user info;
    if (identity(a)) return -1;
    memset(&info, 0, sizeof(info));
    if (ioctl(a->fd, MEMGETINFO, &info)) return -1;
    if (info.type != MTD_NANDFLASH || info.size != BBB_PART_BLOCKS * BBB_BLOCK_BYTES ||
        info.erasesize != BBB_BLOCK_BYTES || info.writesize != BBB_PAGE_BYTES ||
        (a->access == REPLACE_ACCESS && !(info.flags & MTD_WRITEABLE))) return rejected(EINVAL);
    return 0;
}
static int bind_access(struct bbb_mtd_adapter *a, int fd,
                       const struct stat *authenticated, unsigned access)
{
    struct mtd_ecc_stats stats;
    if (!a) return rejected(EINVAL);
    /* Invalidate first, including argument/flags/rebind failures. Old retained
     * callbacks still point here and must never retain a usable capability. */
    struct stat expected;
    if (authenticated) expected = *authenticated;
    memset(a, 0, sizeof(*a)); a->fd = -1;
    if (!authenticated || fd < 0) return rejected(EINVAL);
    if (geteuid()) return rejected(EPERM);
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0) return -1;
    if ((flags & O_PATH) ||
        (flags & O_ACCMODE) != (access == CAPTURE_ACCESS ? O_RDONLY : O_RDWR))
        return rejected(EACCES);
    if (flags & O_APPEND) return rejected(EINVAL);
    a->fd = fd; a->identity = expected; a->bound = 1; a->access = access;
    if (geometry(a) || flock(fd, LOCK_EX | LOCK_NB) ||
        ioctl(fd, MTDFILEMODE, MTD_FILE_MODE_NORMAL) || ioctl(fd, ECCGETSTATS, &stats)) {
        int saved = errno;
        return invalidate(a, saved);
    }
    return 0;
}
int bbb_mtd_bind(struct bbb_mtd_adapter *a, int fd, const struct stat *authenticated)
{
    return bind_access(a, fd, authenticated, REPLACE_ACCESS);
}
int bbb_mtd_capture_bind(struct bbb_mtd_adapter *a, int fd, const struct stat *authenticated)
{
    return bind_access(a, fd, authenticated, CAPTURE_ACCESS);
}
static int observe(void *context, uint8_t bad[BBB_PART_BLOCKS])
{
    struct bbb_mtd_adapter *a = context;
    if (!bad) return rejected(EINVAL);
    memset(bad, 2, BBB_PART_BLOCKS);
    if (geometry(a)) return -1;
    for (unsigned i = 0; i < BBB_PART_BLOCKS; i++) {
        int64_t offset = (int64_t)i * BBB_BLOCK_BYTES;
        int state = ioctl(a->fd, MEMGETBADBLOCK, &offset);
        if (state < 0) return -1;
        bad[i] = state ? 1 : 0;
    }
    return identity(a);
}
static int page_offset(uint32_t offset)
{
    if (offset % BBB_PAGE_BYTES || offset > BBB_PART_BLOCKS * BBB_BLOCK_BYTES - BBB_PAGE_BYTES)
        return rejected(EINVAL);
    return 0;
}
static int read_page(void *context, uint32_t offset, uint8_t page[BBB_PAGE_BYTES])
{
    struct bbb_mtd_adapter *a = context;
    struct mtd_ecc_stats before, after;
    if (!page) return rejected(EINVAL);
    if (page_offset(offset) || identity(a)) return -1;
    if (ioctl(a->fd, ECCGETSTATS, &before)) return -1;
    ssize_t got;
    unsigned interrupted = 0;
    do {
        got = pread(a->fd, page, BBB_PAGE_BYTES, offset);
    } while (got < 0 && errno == EINTR && ++interrupted < 8);
    int read_error = got < 0 ? errno : 0;
    if (ioctl(a->fd, ECCGETSTATS, &after)) return -1;
    if (before.failed != after.failed) return rejected(EBADMSG);
    if (got != BBB_PAGE_BYTES) return rejected(got < 0 ? read_error : EIO);
    a->corrected_bits += (uint32_t)(after.corrected - before.corrected);
    return identity(a);
}
static int good_block(struct bbb_mtd_adapter *a, uint32_t offset)
{
    int64_t block = offset / BBB_BLOCK_BYTES * BBB_BLOCK_BYTES;
    int state = ioctl(a->fd, MEMGETBADBLOCK, &block);
    return state == 0 ? 0 : state < 0 ? -1 : rejected(EIO);
}
static int erase_block(void *context, uint32_t offset)
{
    struct bbb_mtd_adapter *a = context;
    struct erase_info_user request = {offset, BBB_BLOCK_BYTES};
    if (!a || !a->bound || a->access != REPLACE_ACCESS) return rejected(EPERM);
    if (offset % BBB_BLOCK_BYTES || offset >= BBB_PART_BLOCKS * BBB_BLOCK_BYTES)
        return rejected(EINVAL);
    if (geometry(a) || good_block(a, offset)) return -1;
    /* No EINTR retry: a failed operation may already have changed the medium. */
    return ioctl(a->fd, MEMERASE, &request);
}
static int program_page(void *context, uint32_t offset, const uint8_t page[BBB_PAGE_BYTES])
{
    struct bbb_mtd_adapter *a = context;
    if (!a || !a->bound || a->access != REPLACE_ACCESS) return rejected(EPERM);
    if (!page) return rejected(EINVAL);
    if (page_offset(offset) || identity(a) || good_block(a, offset)) return -1;
    ssize_t wrote = pwrite(a->fd, page, BBB_PAGE_BYTES, offset);
    /* Short/EINTR writes are unresolved partial mutation, never write-all. */
    if (wrote != BBB_PAGE_BYTES) return wrote < 0 ? -1 : rejected(EIO);
    return identity(a);
}
int bbb_mtd_callbacks(struct bbb_mtd_adapter *a, struct bbb_map_io *io)
{
    if (!io) return rejected(EINVAL);
    memset(io, 0, sizeof(*io));
    if (!a || !a->bound || a->access != REPLACE_ACCESS) return rejected(EPERM);
    if (geometry(a)) return -1;
    *io = (struct bbb_map_io){a, observe, read_page, erase_block, program_page};
    return 0;
}
int bbb_mtd_capture_callbacks(struct bbb_mtd_adapter *a, struct bbb_map_io *io)
{
    if (!io) return rejected(EINVAL);
    memset(io, 0, sizeof(*io));
    if (!a || !a->bound || a->access != CAPTURE_ACCESS) return rejected(EPERM);
    if (geometry(a)) return -1;
    *io = (struct bbb_map_io){a, observe, read_page, NULL, NULL};
    return 0;
}
int bbb_mtd_recheck(struct bbb_mtd_adapter *a)
{
    return geometry(a);
}
