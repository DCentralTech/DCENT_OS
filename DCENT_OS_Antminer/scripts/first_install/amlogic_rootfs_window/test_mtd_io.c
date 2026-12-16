/* SPDX-License-Identifier: GPL-3.0-only */
#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "mtd_io.h"

#include <assert.h>
#include <errno.h>
#include <mtd/mtd-user.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

/* Ubuntu ARMv7 glibc redirects its time64/large-file ABI symbols. */
#ifdef AML_FIXTURE_ARM_GLIBC_TIME64
#define __real_fstat __real___fstat64_time64
#define __wrap_fstat __wrap___fstat64_time64
#define __wrap_ioctl __wrap___ioctl_time64
#define __real_pread __real_pread64
#define __wrap_pread __wrap_pread64
#define __real_pwrite __real_pwrite64
#define __wrap_pwrite __wrap_pwrite64
#endif

#define MTD_BYTES UINT32_C(0x09900000)
#define BLOCKS (AML_ROOTFS_BYTES / AML_ERASE_BYTES)

enum fault {
    CLEAN, OUTSIDE_MARKS, BAD_INSIDE, UNKNOWN_MAP, WRONG_GEOMETRY,
    ERASE_ERROR, BAD_AFTER_ERASE, FINAL_PROGRAM_ERROR, SHORT_PROGRAM, INTERRUPTED_PROGRAM,
    READ_ERROR, SHORT_READ, UNCLEAN_ECC, WRONG_ERASED_TAIL,
};

struct nand_fixture {
    int fd;
    enum fault fault;
    uint32_t page, last_program, last_read;
    unsigned erase_calls, program_calls, read_calls, block_calls, failed_ecc;
    size_t bytes;
    int terminal;
};

static struct nand_fixture nand;

int __real_fstat(int fd, struct stat *node);
ssize_t __real_pwrite(int fd, const void *page, size_t bytes, off_t offset);
ssize_t __real_pread(int fd, void *page, size_t bytes, off_t offset);

static int fail_with(int error)
{
    nand.terminal = 1;
    errno = error;
    return -1;
}

int __wrap_fstat(int fd, struct stat *node)
{
    int status = __real_fstat(fd, node);
    if (!status && fd == nand.fd) {
        node->st_mode = S_IFCHR | 0600;
        node->st_rdev = makedev(90, 10);
    }
    return status;
}

static void assert_inside(off_t offset, uint32_t size)
{
    assert(offset >= AML_ROOTFS_FIRST && offset <= AML_ROOTFS_END - size);
    assert(offset % size == 0);
    assert(!nand.terminal);
}

int __wrap_ioctl(int fd, unsigned long command, ...)
{
    va_list args;
    void *argument;
    unsigned long mode;

    assert(fd == nand.fd);
    va_start(args, command);
    if (command == MTDFILEMODE) {
        mode = va_arg(args, unsigned long);
        va_end(args);
        assert(mode == MTD_FILE_MODE_NORMAL);
        return 0;
    }
    argument = va_arg(args, void *);
    va_end(args);

    switch (command) {
    case MEMGETINFO:
        *((struct mtd_info_user *)argument) = (struct mtd_info_user){
            .type = MTD_NANDFLASH, .size = MTD_BYTES, .flags = MTD_WRITEABLE,
            .erasesize = AML_ERASE_BYTES, .writesize = nand.fault == WRONG_GEOMETRY ? 999 : nand.page,
            .oobsize = 64,
        };
        return 0;
    case ECCGETSTATS:
        *((struct mtd_ecc_stats *)argument) = (struct mtd_ecc_stats){.failed = nand.failed_ecc};
        return 0;
    case MEMGETBADBLOCK: {
        int64_t offset = *(int64_t *)argument;
        /* This model has known marked blocks one block before or after the window.
         * If a future caller asks for their state this assertion fails the replay.
         */
        if (nand.fault == OUTSIDE_MARKS)
            assert(offset != AML_ROOTFS_FIRST - AML_ERASE_BYTES && offset != AML_ROOTFS_END);
        assert_inside(offset, AML_ERASE_BYTES);
        ++nand.block_calls;
        if (nand.fault == UNKNOWN_MAP && offset == AML_ROOTFS_FIRST)
            return fail_with(EIO);
        if (nand.fault == BAD_INSIDE && offset == AML_ROOTFS_END - AML_ERASE_BYTES)
            return 1;
        if (nand.fault == BAD_AFTER_ERASE && nand.erase_calls == BLOCKS &&
            offset == AML_ROOTFS_FIRST)
            return 1;
        return 0;
    }
    case MEMERASE: {
        const struct erase_info_user *block = argument;
        unsigned char erased[AML_ERASE_BYTES];
        assert(block->length == AML_ERASE_BYTES);
        assert_inside(block->start, AML_ERASE_BYTES);
        assert(block->start == AML_ROOTFS_FIRST + nand.erase_calls * AML_ERASE_BYTES);
        ++nand.erase_calls;
        if (nand.fault == ERASE_ERROR && nand.erase_calls == 3)
            return fail_with(EIO);
        memset(erased, 0xff, sizeof erased);
        return __real_pwrite(fd, erased, sizeof erased, block->start) == (ssize_t)sizeof erased ? 0 : -1;
    }
    default:
        assert(!"unexpected ioctl");
        return -1;
    }
}

ssize_t __wrap_pwrite(int fd, const void *page, size_t bytes, off_t offset)
{
    assert(fd == nand.fd && bytes == nand.page);
    assert_inside(offset, nand.page);
    assert(offset == AML_ROOTFS_FIRST + nand.program_calls * nand.page);
    assert(nand.erase_calls == BLOCKS);
    ++nand.program_calls;
    nand.last_program = offset;
    if (nand.fault == FINAL_PROGRAM_ERROR && offset == AML_ROOTFS_END - nand.page)
        return fail_with(EIO);
    if (nand.fault == INTERRUPTED_PROGRAM && nand.program_calls == 1)
        return fail_with(EINTR);
    if (nand.fault == SHORT_PROGRAM && nand.program_calls == 2) {
        nand.terminal = 1;
        return __real_pwrite(fd, page, bytes / 2, offset);
    }
    return __real_pwrite(fd, page, bytes, offset);
}

ssize_t __wrap_pread(int fd, void *page, size_t bytes, off_t offset)
{
    const size_t current = offset - AML_ROOTFS_FIRST;
    ssize_t status;
    assert(fd == nand.fd && bytes == nand.page);
    assert_inside(offset, nand.page);
    assert(offset == AML_ROOTFS_FIRST + nand.read_calls * nand.page);
    ++nand.read_calls;
    nand.last_read = offset;
    if (nand.fault == READ_ERROR)
        return fail_with(EIO);
    if (nand.fault == SHORT_READ) {
        nand.terminal = 1;
        return __real_pread(fd, page, bytes / 2, offset);
    }
    status = __real_pread(fd, page, bytes, offset);
    if (nand.fault == UNCLEAN_ECC) {
        ++nand.failed_ecc;
        nand.terminal = 1;
    }
    if (nand.fault == WRONG_ERASED_TAIL && current >= nand.bytes) {
        ((unsigned char *)page)[0] ^= 1;
        nand.terminal = 1;
    }
    return status;
}

static void run(const char *name, enum fault fault, uint32_t page,
                const void *payload, size_t bytes, enum aml_window_phase expected)
{
    struct aml_mtd_window adapter;
    struct aml_window_io io;
    struct aml_window_result result;
    unsigned char guard = 'Q', checked;
    FILE *storage = tmpfile();
    assert(storage);
    nand = (struct nand_fixture){.fd = fileno(storage), .fault = fault, .page = page, .bytes = bytes};
    assert(ftruncate(nand.fd, MTD_BYTES) == 0);
    assert(__real_pwrite(nand.fd, &guard, 1, AML_ROOTFS_FIRST - 1) == 1);
    assert(__real_pwrite(nand.fd, &guard, 1, AML_ROOTFS_END) == 1);

    if (fault == WRONG_GEOMETRY) {
        assert(aml_mtd_bind(&adapter, nand.fd, &io) < 0);
        assert(adapter.fd == -1 && !io.program && !io.erase);
        assert(!nand.erase_calls && !nand.program_calls);
        printf("{\"case\":\"%s\",\"geometry_refused\":true}\n", name);
        fclose(storage);
        return;
    }
    assert(aml_mtd_bind(&adapter, nand.fd, &io) == 0);
    assert(io.is_bad(io.context, AML_ROOTFS_FIRST - AML_ERASE_BYTES) == -1);
    assert(io.erase(io.context, AML_ROOTFS_END) == -1);
    assert(io.program(io.context, AML_ROOTFS_END, payload, page) == -1);
    assert(io.read(io.context, AML_ROOTFS_END, &checked, page) == -1);
    int outcome = aml_replace_window(&io, payload, bytes, &result);
    assert((outcome == 0) == (expected == AML_WINDOW_COMPLETE));
    assert(result.phase == expected);
    assert(result.erase_calls == nand.erase_calls && result.program_calls == nand.program_calls);
    if (expected == AML_WINDOW_ADMISSION)
        assert(!nand.erase_calls && !nand.program_calls);
    if (fault == ERASE_ERROR)
        assert(nand.erase_calls == 3 && !nand.program_calls);
    if (fault == BAD_AFTER_ERASE)
        assert(nand.erase_calls == BLOCKS && !nand.program_calls);
    if (fault == FINAL_PROGRAM_ERROR)
        assert(nand.last_program == AML_ROOTFS_END - page && !nand.read_calls);
    if (fault == SHORT_PROGRAM || fault == INTERRUPTED_PROGRAM)
        assert(nand.program_calls == (fault == SHORT_PROGRAM ? 2U : 1U) && !nand.read_calls);
    if (expected == AML_WINDOW_COMPLETE)
        assert(result.verified_pages == AML_ROOTFS_BYTES / page &&
               nand.program_calls == (bytes + page - 1) / page &&
               nand.last_read == AML_ROOTFS_END - page);
    assert(__real_pread(nand.fd, &checked, 1, AML_ROOTFS_FIRST - 1) == 1 && checked == guard);
    assert(__real_pread(nand.fd, &checked, 1, AML_ROOTFS_END) == 1 && checked == guard);
    printf("{\"case\":\"%s\",\"phase\":%d,\"terminal_offset\":%u,\"erase_calls\":%u,"
           "\"program_calls\":%u,\"verified_pages\":%u,\"map_queries\":%u,\"neighbors_unchanged\":true}\n",
           name, result.phase, result.physical, result.erase_calls, result.program_calls,
           result.verified_pages, nand.block_calls);
    fclose(storage);
}

static unsigned char *read_signed_fixture(const char *path, size_t *bytes)
{
    FILE *source = fopen(path, "rb");
    long length;
    unsigned char *payload;
    assert(source && fseek(source, 0, SEEK_END) == 0);
    length = ftell(source);
    assert(length > 0 && length <= (long)AML_ROOTFS_BYTES);
    assert(fseek(source, 0, SEEK_SET) == 0);
    payload = malloc(length);
    assert(payload && fread(payload, 1, length, source) == (size_t)length);
    assert(fclose(source) == 0);
    *bytes = length;
    return payload;
}

int main(int argc, char **argv)
{
    unsigned char sample[] = "unaligned ordinary-file payload";
    unsigned char *released, *full_backup = malloc(AML_ROOTFS_BYTES);
    size_t released_bytes;

    assert(argc == 2 && full_backup);
    released = read_signed_fixture(argv[1], &released_bytes);
    memset(full_backup, 0xa5, AML_ROOTFS_BYTES);
    run("signed_s21_2048", CLEAN, 2048, released, released_bytes, AML_WINDOW_COMPLETE);
    run("signed_s21_4096_outside_marks", OUTSIDE_MARKS, 4096, released, released_bytes, AML_WINDOW_COMPLETE);
    run("full_restore", CLEAN, 2048, full_backup, AML_ROOTFS_BYTES, AML_WINDOW_COMPLETE);
    run("oversized", CLEAN, 2048, full_backup, AML_ROOTFS_BYTES + 1, AML_WINDOW_ADMISSION);
    run("inside_mark", BAD_INSIDE, 2048, sample, sizeof sample, AML_WINDOW_ADMISSION);
    run("unknown_map", UNKNOWN_MAP, 2048, sample, sizeof sample, AML_WINDOW_ADMISSION);
    run("geometry", WRONG_GEOMETRY, 2048, sample, sizeof sample, AML_WINDOW_ADMISSION);
    run("erase_eio", ERASE_ERROR, 2048, sample, sizeof sample, AML_WINDOW_ERASE);
    run("new_mark_before_program", BAD_AFTER_ERASE, 2048, sample, sizeof sample, AML_WINDOW_PROGRAM);
    run("final_page_program_eio", FINAL_PROGRAM_ERROR, 2048, full_backup, AML_ROOTFS_BYTES, AML_WINDOW_PROGRAM);
    run("short_program", SHORT_PROGRAM, 2048, released, released_bytes, AML_WINDOW_PROGRAM);
    run("interrupted_program", INTERRUPTED_PROGRAM, 2048, sample, sizeof sample, AML_WINDOW_PROGRAM);
    run("read_eio", READ_ERROR, 2048, sample, sizeof sample, AML_WINDOW_VERIFY);
    run("short_read", SHORT_READ, 2048, sample, sizeof sample, AML_WINDOW_VERIFY);
    run("ecc_failed_counter", UNCLEAN_ECC, 2048, sample, sizeof sample, AML_WINDOW_VERIFY);
    run("wrong_erased_tail", WRONG_ERASED_TAIL, 2048, sample, sizeof sample, AML_WINDOW_VERIFY);
    free(released);
    free(full_backup);
    return 0;
}
