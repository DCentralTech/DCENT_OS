/* SPDX-License-Identifier: GPL-3.0-only */
#define _POSIX_C_SOURCE 200809L
#include "mtd_io.h"

#include <errno.h>
#include <fcntl.h>
#include <mtd/mtd-user.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#define AML_MTD5_BYTES UINT32_C(0x09900000)
#define AML_MTD_MAJOR 90
#define AML_MTD5_RW_MINOR 10

static int in_bounds(uint32_t physical, uint32_t length)
{
    return physical >= AML_ROOTFS_FIRST && length && length <= AML_ROOTFS_BYTES &&
           physical <= AML_ROOTFS_END - length && physical % length == 0;
}

static int reject(int error)
{
    errno = error;
    return -1;
}

static int block_state(void *context, uint32_t physical)
{
    struct aml_mtd_window *mtd = context;
    int64_t offset = physical;
    if (mtd->fd < 0 || !in_bounds(physical, AML_ERASE_BYTES))
        return reject(EINVAL);
    return ioctl(mtd->fd, MEMGETBADBLOCK, &offset);
}

#ifndef AML_MTD_PROBE_ONLY
static int erase_block(void *context, uint32_t physical)
{
    struct aml_mtd_window *mtd = context;
    struct erase_info_user region = {.start = physical, .length = AML_ERASE_BYTES};
    if (mtd->fd < 0 || !in_bounds(physical, AML_ERASE_BYTES))
        return reject(EINVAL);
    return ioctl(mtd->fd, MEMERASE, &region);
}

static ssize_t program_page(void *context, uint32_t physical, const void *page, size_t bytes)
{
    struct aml_mtd_window *mtd = context;
    if (mtd->fd < 0 || !page || bytes != mtd->page_bytes || !in_bounds(physical, mtd->page_bytes))
        return reject(EINVAL);
    return pwrite(mtd->fd, page, bytes, physical);
}

static ssize_t read_page(void *context, uint32_t physical, void *page, size_t bytes)
{
    struct aml_mtd_window *mtd = context;
    struct mtd_ecc_stats before, after;
    ssize_t received;

    if (mtd->fd < 0 || !page || bytes != mtd->page_bytes || !in_bounds(physical, mtd->page_bytes))
        return reject(EINVAL);
    if (ioctl(mtd->fd, ECCGETSTATS, &before))
        return -1;
    received = pread(mtd->fd, page, bytes, physical);
    if (received < 0 || ioctl(mtd->fd, ECCGETSTATS, &after))
        return -1;
    if (before.failed != after.failed)
        return reject(EBADMSG);
    return received;
}
#endif

static int bind_device(struct aml_mtd_window *mtd, int fd, struct aml_window_io *io, int access)
{
    struct mtd_info_user info;
    struct mtd_ecc_stats ecc;
    struct stat node;
    int flags;

    if (!mtd || !io)
        return reject(EINVAL);
    *mtd = (struct aml_mtd_window){.fd = -1};
    *io = (struct aml_window_io){0};
    flags = fcntl(fd, F_GETFL);
    if (flags < 0 || fstat(fd, &node))
        return -1;
    if ((flags & (O_ACCMODE | O_APPEND)) != access || !S_ISCHR(node.st_mode) ||
        major(node.st_rdev) != AML_MTD_MAJOR || minor(node.st_rdev) != AML_MTD5_RW_MINOR)
        return reject(EACCES);
    if (ioctl(fd, MEMGETINFO, &info))
        return -1;
    if (info.type != MTD_NANDFLASH || (access == O_RDWR && !(info.flags & MTD_WRITEABLE)) ||
        info.size != AML_MTD5_BYTES || info.erasesize != AML_ERASE_BYTES ||
        !info.oobsize || !aml_valid_page_bytes(info.writesize))
        return reject(ENODEV);
    if (ioctl(fd, MTDFILEMODE, (unsigned long)MTD_FILE_MODE_NORMAL) ||
        ioctl(fd, ECCGETSTATS, &ecc))
        return -1;
    *mtd = (struct aml_mtd_window){.fd = fd, .page_bytes = info.writesize};
    *io = (struct aml_window_io){
        .context = mtd, .page_bytes = info.writesize, .is_bad = block_state,
    };
    return 0;
}

int aml_mtd_bind_readonly(struct aml_mtd_window *mtd, int fd, struct aml_window_io *io)
{
    return bind_device(mtd, fd, io, O_RDONLY);
}

#ifndef AML_MTD_PROBE_ONLY
int aml_mtd_bind(struct aml_mtd_window *mtd, int fd, struct aml_window_io *io)
{
    if (bind_device(mtd, fd, io, O_RDWR))
        return -1;
    io->erase = erase_block;
    io->program = program_page;
    io->read = read_page;
    return 0;
}
#endif
