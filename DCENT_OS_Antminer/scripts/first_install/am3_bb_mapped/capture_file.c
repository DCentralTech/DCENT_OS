/* SPDX-License-Identifier: GPL-3.0-only
 * Borrowed-FD capture into parent-owned RAM storage. No standalone entry. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <linux/magic.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/vfs.h>
#include "capture_file.h"

static int output_check(int fd, struct stat *st)
{
    struct statfs fs;
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || fstat(fd, st) || fstatfs(fd, &fs)) return -1;
    if ((flags & O_ACCMODE) != O_RDWR || (flags & (O_PATH | O_APPEND)) ||
        !S_ISREG(st->st_mode) || (st->st_mode & 07777) != 0600 ||
        st->st_uid || st->st_gid || st->st_nlink != 1 ||
        st->st_size != BBB_PAYLOAD_BYTES ||
        st->st_blocks != BBB_PAYLOAD_BYTES / 512 || fs.f_type != TMPFS_MAGIC) {
        errno = EINVAL; return -1;
    }
    return 0;
}
static int same_output(const struct stat *a, const struct stat *b)
{
    /* Expected memory writes may update timestamps; inode custody must hold. */
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
        a->st_mode == b->st_mode && a->st_uid == b->st_uid &&
        a->st_gid == b->st_gid && a->st_nlink == b->st_nlink &&
        a->st_size == b->st_size && a->st_blocks == b->st_blocks;
}
int bbb_capture_to_tmpfs(struct bbb_mtd_adapter *adapter, const struct bbb_map_plan *plan,
                         int output_fd, struct bbb_capture_observation *report)
{
    struct stat initial, final;
    struct bbb_map_io io;
    struct bbb_map_plan derived;
    int error = EIO, accepted = 0;
    if (!report) { errno = EINVAL; return -1; }
    memset(report, 0, sizeof(*report));
    memset(report->final_map, 2, sizeof(report->final_map));
    report->core_result = -1;
    if (!adapter || !plan || output_fd < 0 ||
        bbb_map_prepare(&derived, plan->bad) ||
        memcmp(derived.physical, plan->physical, sizeof(derived.physical))) {
        errno = EINVAL; return -1;
    }
    if (bbb_mtd_capture_callbacks(adapter, &io) || output_check(output_fd, &initial)) return -1;
    if (io.erase || io.program) { errno = EPERM; return -1; }
    void *mapping = mmap(NULL, BBB_PAYLOAD_BYTES, PROT_READ | PROT_WRITE,
                         MAP_SHARED, output_fd, 0);
    if (mapping == MAP_FAILED) return -1;
    report->corrected_bits_before = adapter->corrected_bits;
    report->core_result = bbb_map_capture(plan, mapping, BBB_PAYLOAD_BYTES, &io,
                                         &report->captured_pages);
    report->corrected_bits_after = adapter->corrected_bits;
    if (report->core_result == BBB_MAP_OK && report->captured_pages ==
        BBB_PAYLOAD_BYTES / BBB_PAGE_BYTES) {
        if (io.observe(io.context, report->final_map) ||
            memcmp(report->final_map, plan->bad, BBB_PART_BLOCKS)) {
            report->core_result = BBB_MAP_CHANGED;
        } else if (bbb_mtd_recheck(adapter) || output_check(output_fd, &final)) {
            error = errno;
        } else if (!same_output(&initial, &final)) {
            error = ESTALE;
        } else accepted = 1;
    }
    /* Every mapped path attempts unmap. An unmap failure is NEVER admitted;
     * outer helper-process ownership/reap remains a separate requirement. */
    if (munmap(mapping, BBB_PAYLOAD_BYTES)) return -1;
    if (!accepted) { errno = error; return -1; }
    /* Recheck ordinary identity after unmap, before exposing a candidate. */
    if (output_check(output_fd, &final)) return -1;
    if (!same_output(&initial, &final)) { errno = ESTALE; return -1; }
    report->complete_candidate = 1;
    return 0;
}
