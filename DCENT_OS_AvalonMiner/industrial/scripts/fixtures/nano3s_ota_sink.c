/* SPDX-License-Identifier: GPL-3.0-only */
/* Host boundary for mm_ota::serve. All media and selector storage are files. */
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>
#include "mm_ota.h"
#include "libuboot.h"

#undef OTA_UBI_SYSFS
#undef OTA_SUCCEED_FILE
#undef OTA_ENV_LIST_FILE
#define OTA_UBI_SYSFS "ubi"
#define OTA_SUCCEED_FILE "success"
#define OTA_ENV_LIST_FILE "transaction/list"
#define DCENT_BOOT_CHOSEN "chosen"
#define DCENT_MOUNTS "mounts"
#define DCENT_MTD_SYSFS "mtd"

static int result = 999, staged = 0, reboot_intent = 0, stores = 0;
static const char *fault;
static int unix_mode;
static ssize_t stream_read(int fd, void *buf, size_t len, int flags)
{
    return read(fd, buf, len);
}

static ssize_t record_reply(int fd, const void *buf, size_t len, int flags)
{
    assert(len == sizeof(mm_ota_msg));
    const mm_ota_msg *msg = buf;
    assert((unsigned)msg->magic == MM_OTA_MAGIC && msg->type == MM_OTA_MSG_TYPE);
    result = msg->upgrade.error;
    if (unix_mode)
        return send(fd, buf, len, MSG_NOSIGNAL);
    return len;
}

static int open_stage(const char *name, unsigned int flags)
{
    ++staged;
    return memfd_create(name, flags);
}

#define recv stream_read
#define send record_reply
#define memfd_create open_stage
#include "mm_ota.c"
#undef recv
#undef send
#undef memfd_create

static const struct { const char *name; int size; } parts[] = {
    {"uboot_a", 2<<20}, {"uboot_b", 2<<20}, {"linux_a", 8<<20}, {"linux_b", 8<<20},
    {"rootfs_a", 48<<20}, {"rootfs_b", 48<<20}, {"app_a", 14<<20}, {"app_b", 14<<20},
};
static int erased[8], verified[8];

int mtd_dev_init(void) { return 0; }
void mtd_dev_cleanup(void) {}
int mtd_dev_from_name(const char *name)
{
    for (int i = 0; i < 8; i++)
        if (!strcmp(name, parts[i].name))
            return i;
    return -1;
}
long long mtd_dev_size(int num)
{
    if (num < 0 || num >= 8) return -1;
    return parts[num].size - (!strcmp(fault, "layout") && num == 3);
}
int mtd_dev_erase(int num, long long start, long long len)
{
    assert(num >= 0 && num < 8 && !start && len == parts[num].size);
    unsigned char erased_block[65536];
    memset(erased_block, 0xff, sizeof erased_block);
    int fd = open(parts[num].name, O_WRONLY);
    assert(fd >= 0);
    for (long long n = 0; n < len; n += sizeof erased_block)
        assert(write(fd, erased_block, sizeof erased_block) == sizeof erased_block);
    assert(close(fd) == 0);
    ++erased[num];
    return 0;
}
int mtd_dev_write(int num, long long off, const void *buf, size_t len)
{
    int fd = open(parts[num].name, O_WRONLY);
    assert(fd >= 0 && erased[num] && off >= 0 && off + len <= parts[num].size);
    int rc = pwrite(fd, buf, len, off) == (ssize_t)len ? 0 : -EIO;
    assert(close(fd) == 0);
    return rc;
}
int mtd_dev_write_end(int num, int commit) { return 0; }
int mtd_dev_verify(int num, int expected_fd, long long len)
{
    int fd = open(parts[num].name, O_RDONLY);
    unsigned char got[4096], expected[4096];
    assert(fd >= 0 && erased[num]);
    for (long long off = 0; off < len; off += sizeof got) {
        size_t n = len - off < sizeof got ? (size_t)(len - off) : sizeof got;
        assert(pread(fd, got, n, off) == (ssize_t)n);
        assert(pread(expected_fd, expected, n, off) == (ssize_t)n);
        assert(!memcmp(got, expected, n));
    }
    assert(close(fd) == 0);
    if (!strcmp(fault, "readback") && num == 7) return -EIO;
    ++verified[num];
    return 0;
}

int __real_libuboot_env_store(struct uboot_ctx *);
int __wrap_libuboot_env_store(struct uboot_ctx *ctx)
{
    ++stores;
    if (!strcmp(fault, "store")) return -EIO;
    if (!strcmp(fault, "store_lost")) return 0;
    int rc = __real_libuboot_env_store(ctx);
    if (!strcmp(fault, "store_after") && rc == 0) return -EIO;
    if (!strcmp(fault, "store_torn") && rc == 0) {
        /* Stop after the first 512 bytes of the newly stored redundant copy. */
        unsigned char old[65536], bytes[65536];
        int fd = open("previous", O_RDONLY);
        assert(read(fd, old, sizeof old) == sizeof old);
        close(fd);
        int changed = 0;
        const char *copies[] = {"primary", "spare"};
        for (int i = 0; i < 2; i++) {
            fd = open(copies[i], O_RDWR);
            assert(read(fd, bytes, sizeof bytes) == sizeof bytes);
            if (memcmp(bytes, old, sizeof old)) {
                memset(bytes + 512, 0xff, sizeof bytes - 512);
                assert(pwrite(fd, bytes, sizeof bytes, 0) == sizeof bytes);
                ++changed;
            }
            close(fd);
        }
        assert(changed == 1);
        return -EIO;
    }
    return rc;
}

void osif_log(osif_loglvl_t level, const char *fmt, ...) {}
osif_status_t osif_thread_create(osif_thread_t **t, const char *name, osif_thread_fn fn,
                                 void *arg, size_t stack_bytes) { abort(); }
void ota_arm_reboot(void) { ++reboot_intent; }

int main(int argc, char **argv)
{
    assert(argc == 3 || (argc == 4 && !strcmp(argv[3], "--unix")));
    unix_mode = argc == 4;
    fault = argv[2];
    int fd;
    if (unix_mode) {
        int listener = listener_create(argv[1]);
        assert(listener >= 0);
        puts("listening");
        fflush(stdout);
        fd = accept(listener, NULL, NULL);
        close(listener);
    } else {
        fd = open(argv[1], O_RDONLY);
    }
    assert(fd >= 0);
    ota_mtd_ctx ctx;
    ota_state_t *state = malloc(ota_state_size());
    assert(state);
    serve(fd, state, &ctx);
    assert(close(fd) == 0);
    free(state);
    printf("%d %d %d %d %d", result, staged, stores, ota_latched(), reboot_intent);
    for (int i = 0; i < 8; ++i)
        printf(" %d %d", erased[i], verified[i]);
    puts("");
    return 0;
}
