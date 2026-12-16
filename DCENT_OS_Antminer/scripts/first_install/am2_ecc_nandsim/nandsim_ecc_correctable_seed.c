/* SPDX-License-Identifier: GPL-2.0-or-later
 * Test-only one-bit ECC correction, for one fresh disposable QEMU nandsim.
 * Pattern: Linux v6.1.180 drivers/mtd/tests/nandbiterrs.c:98-123,178-195.
 * Fixed /dev/mtd2 only; no erase or other device API. RAW programming includes
 * saved OOB bytes unchanged, with byte equality independently checked afterward.
 */
#define _GNU_SOURCE
#define _FILE_OFFSET_BITS 64
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/major.h>
#include <mtd/mtd-user.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <unistd.h>

#if !defined(__arm__) || !defined(__ARM_EABI__)
#error "This fixture must be compiled for ARM EABI, never a native HOST binary"
#endif
_Static_assert(sizeof(off_t) == 8, "64-bit file offsets required");

enum { PAGE = 2048, OOB = 64, ERASE = 131072, WINDOW = 2097152 };
static const char device[] = "/dev/mtd2";
static const char *selection = "unset", *stage = "arguments";
static size_t seeded_pages;
static int mutation_started;
static struct stat original_device;

static void fail(const char *reason)
{
    int saved = errno;
    printf("{\"schema\":\"AM2-QEMU-nandsim-correctable-ECC-premise/v1\","
           "\"accepted\":false,\"stage\":\"%s\",\"reason\":\"%s\","
           "\"errno\":%d,\"page\":\"%s\",\"mutation_started\":%s,"
           "\"seeded_pages\":%zu}\n", stage, reason, saved, selection,
           mutation_started ? "true" : "false", seeded_pages);
    exit(1); /* The caller must retain failure; this fixture never rolls back. */
}

static void require(int condition, const char *reason)
{
    if (!condition) { errno = EINVAL; fail(reason); }
}

static size_t small_file(const char *path, unsigned char *buf, size_t capacity)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) fail("read-only-identity-open");
    struct stat st;
    if (fstat(fd, &st)) fail("read-only-identity-fstat");
    require(S_ISREG(st.st_mode), "identity-must-be-kernel-regular-file");
    size_t used = 0;
    while (used < capacity - 1) {
        ssize_t n = read(fd, buf + used, capacity - 1 - used);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) fail("read-only-identity-read");
        if (!n) break;
        used += (size_t)n;
    }
    unsigned char extra;
    ssize_t n;
    do { n = read(fd, &extra, 1); } while (n < 0 && errno == EINTR);
    if (n < 0) fail("read-only-identity-extent");
    require(n == 0, "identity-extent-exceeded");
    if (close(fd)) fail("read-only-identity-close");
    buf[used] = 0;
    return used;
}

static void exact_text(const char *path, const char *expected)
{
    unsigned char buf[256];
    size_t n = small_file(path, buf, sizeof(buf));
    require(n == strlen(expected) && !memcmp(buf, expected, n),
            "identity-value-mismatch");
}

static void absent_fault_parameter(const char *path)
{
    unsigned char buf[64];
    size_t n = small_file(path, buf, sizeof(buf));
    /* param_get_charp prints a NULL pointer as (null); empty charp is harmless. */
    require(n == 0 || (n == 1 && buf[0] == '\n') ||
            (n == 7 && !memcmp(buf, "(null)\n", 7)),
            "other-nandsim-fault-enabled");
}

static void environment(void)
{
    struct utsname u;
    unsigned char buf[4096];
    require(getuid() == 0 && geteuid() == 0, "root-required");
    if (uname(&u)) fail("uname");
    require(!strcmp(u.release, "6.1.0-52-armmp") &&
            !strcmp(u.machine, "armv7l"), "exact-ARM-kernel-required");
    size_t n = small_file("/proc/device-tree/compatible", buf, sizeof(buf));
    static const char compatible[] = "linux,dummy-virt";
    require(n == sizeof(compatible) && !memcmp(buf, compatible, n),
            "dummy-virt-DT-required");
    n = small_file("/proc/cmdline", buf, sizeof(buf));
    require(!memchr(buf, 0, n), "cmdline-interior-NUL");
    unsigned markers = 0;
    char *save = NULL;
    for (char *t = strtok_r((char *)buf, " \t\r\n", &save); t;
         t = strtok_r(NULL, " \t\r\n", &save)) {
        if (!strncmp(t, "dcent_i01_guest=", strlen("dcent_i01_guest="))) {
            require(!strcmp(t, "dcent_i01_guest=ecc-correctable"),
                    "wrong-fixture-marker");
            ++markers;
        }
    }
    require(markers == 1, "one-explicit-fixture-marker-required");
    exact_text("/sys/class/mtd/mtd2/name", "NAND simulator partition 2\n");
    exact_text("/sys/class/mtd/mtd2/dev", "90:4\n");
    exact_text("/sys/class/mtd/mtd2/type", "nand\n");
    exact_text("/sys/class/mtd/mtd2/size", "2097152\n");
    exact_text("/sys/class/mtd/mtd2/erasesize", "131072\n");
    exact_text("/sys/class/mtd/mtd2/writesize", "2048\n");
    exact_text("/sys/class/mtd/mtd2/oobsize", "64\n");
    exact_text("/sys/class/mtd/mtd2/ecc_strength", "1\n");
    exact_text("/sys/class/mtd/mtd2/ecc_step_size", "256\n");
    exact_text("/sys/module/nandsim/parameters/bch", "0\n");
    exact_text("/sys/module/nandsim/parameters/bitflips", "0\n");
    absent_fault_parameter("/sys/module/nandsim/parameters/weakpages");
    absent_fault_parameter("/sys/module/nandsim/parameters/gravepages");
    absent_fault_parameter("/sys/module/nandsim/parameters/weakblocks");
    absent_fault_parameter("/sys/module/nandsim/parameters/badblocks");
}

static int same_stat(const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
        a->st_mode == b->st_mode && a->st_uid == b->st_uid &&
        a->st_gid == b->st_gid && a->st_nlink == b->st_nlink &&
        a->st_size == b->st_size && a->st_rdev == b->st_rdev &&
        a->st_mtim.tv_sec == b->st_mtim.tv_sec &&
        a->st_mtim.tv_nsec == b->st_mtim.tv_nsec &&
        a->st_ctim.tv_sec == b->st_ctim.tv_sec &&
        a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
}

static void device_identity(int fd)
{
    struct stat path, opened;
    if (lstat(device, &path) || fstat(fd, &opened)) fail("device-stat");
    require(S_ISCHR(opened.st_mode) && opened.st_uid == 0 &&
            opened.st_nlink == 1 && major(opened.st_rdev) == MTD_CHAR_MAJOR &&
            minor(opened.st_rdev) == 4 && same_stat(&path, &opened) &&
            same_stat(&original_device, &opened), "fixed-device-epoch-mismatch");
    struct mtd_info_user info;
    memset(&info, 0, sizeof(info));
    if (ioctl(fd, MEMGETINFO, &info)) fail("MEMGETINFO");
    require(info.type == MTD_NANDFLASH && info.size == WINDOW &&
            info.erasesize == ERASE && info.writesize == PAGE &&
            info.oobsize == OOB && (info.flags & MTD_WRITEABLE),
            "exact-device-geometry-required");
}

static int open_device(int flags)
{
    int fd = open(device, flags | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) fail("fixed-device-open");
    device_identity(fd);
    return fd;
}

static void filemode(int fd, int mode)
{
    if (ioctl(fd, MTDFILEMODE, mode)) fail("MTDFILEMODE");
}

static ssize_t page_read(int fd, unsigned char *page, off_t offset)
{
    ssize_t n;
    do { n = pread(fd, page, PAGE, offset); } while (n < 0 && errno == EINTR);
    if (n < 0) fail("page-pread");
    require(n == PAGE, "page-pread-short");
    return n;
}

static void page_write(int fd, const unsigned char *page, off_t offset)
{
    ssize_t n;
    do { n = pwrite(fd, page, PAGE, offset); } while (n < 0 && errno == EINTR);
    if (n < 0) fail("page-pwrite");
    require(n == PAGE, "page-pwrite-short");
}

/* RAW pwrite(data only) leaves nandsim's 2112-byte program buffer short.
 * MEMWRITE explicitly supplies the complete data plus the saved OOB. ioctl
 * status is not a returned-length measurement; the post-read verifies bytes.
 */
static void raw_page_write(int fd, const unsigned char *page,
                           const unsigned char *saved_oob, off_t offset)
{
    struct mtd_write_req req;
    memset(&req, 0, sizeof(req));
    req.start = (uint64_t)offset;
    req.len = PAGE;
    req.ooblen = OOB;
    req.usr_data = (uint64_t)(uintptr_t)page;
    req.usr_oob = (uint64_t)(uintptr_t)saved_oob;
    req.mode = MTD_OPS_RAW;
    if (ioctl(fd, MEMWRITE, &req)) fail("RAW-MEMWRITE-data-plus-saved-OOB");
}

static void read_oob(int fd, off_t offset, unsigned char *oob)
{
    struct mtd_oob_buf64 req;
    memset(&req, 0, sizeof(req));
    req.start = (uint64_t)offset;
    req.length = OOB;
    req.usr_ptr = (uint64_t)(uintptr_t)oob;
    if (ioctl(fd, MEMREADOOB64, &req)) fail("MEMREADOOB64");
    require(req.length == OOB, "OOB-short-read");
}

static struct mtd_ecc_stats stats(int fd)
{
    struct mtd_ecc_stats value;
    memset(&value, 0, sizeof(value));
    if (ioctl(fd, ECCGETSTATS, &value)) fail("ECCGETSTATS");
    return value;
}

static void all_bytes(const unsigned char *buf, size_t n, unsigned char value)
{
    for (size_t i = 0; i < n; ++i)
        require(buf[i] == value, "full-byte-premise-mismatch");
}

static void close_checked(int fd)
{
    if (close(fd)) fail("device-close-sync");
}

int main(int argc, char **argv)
{
    require(argc == 2 && (!strcmp(argv[1], "first") || !strcmp(argv[1], "last")),
            "usage-first-or-last-only");
    selection = argv[1];
    off_t target = !strcmp(selection, "first") ? 0 : WINDOW - PAGE;
    alarm(60);
    stage = "admission";
    environment();
    if (lstat(device, &original_device)) fail("original-device-lstat");
    require(S_ISCHR(original_device.st_mode) && original_device.st_uid == 0 &&
            original_device.st_nlink == 1 &&
            major(original_device.st_rdev) == MTD_CHAR_MAJOR &&
            minor(original_device.st_rdev) == 4, "fixed-character-device-required");
    int lockfd = open_device(O_RDONLY);
    if (flock(lockfd, LOCK_EX | LOCK_NB)) fail("exclusive-fixture-lock");
    unsigned char page[PAGE], expected[PAGE], oob_before[OOB], oob_after[OOB];

    stage = "fresh-erased-window";
    int fd = open_device(O_RDONLY);
    filemode(fd, MTD_FILE_MODE_RAW);
    for (off_t off = 0; off < WINDOW; off += PAGE) {
        page_read(fd, page, off);
        all_bytes(page, PAGE, 0xff);
        read_oob(fd, off, oob_before);
        all_bytes(oob_before, OOB, 0xff);
    }
    close_checked(fd);
    struct mtd_ecc_stats initial = stats(lockfd);
    require(initial.failed == 0 && initial.corrected == 0,
            "fresh-zero-ECC-counters-required");
    stage = "normal-ECC-seed-write";
    environment();
    fd = open_device(O_RDWR);
    filemode(fd, MTD_FILE_MODE_NORMAL);
    memset(expected, 0xaa, PAGE);
    mutation_started = 1;
    for (off_t off = 0; off < WINDOW; off += PAGE) {
        page_write(fd, expected, off);
        ++seeded_pages;
    }
    close_checked(fd); /* mtdchar syncs writable close; it has no fsync. */

    stage = "normal-seed-byte-proof";
    fd = open_device(O_RDONLY);
    filemode(fd, MTD_FILE_MODE_NORMAL);
    for (off_t off = 0; off < WINDOW; off += PAGE) {
        page_read(fd, page, off);
        all_bytes(page, PAGE, 0xaa);
    }
    struct mtd_ecc_stats seeded = stats(fd);
    require(seeded.failed == 0 && seeded.corrected == 0,
            "normal-seed-ECC-premise-failed");
    close_checked(fd);

    stage = "raw-one-bit-rewrite";
    environment();
    fd = open_device(O_RDWR);
    filemode(fd, MTD_FILE_MODE_RAW);
    read_oob(fd, target, oob_before);
    page_read(fd, page, target);
    all_bytes(page, PAGE, 0xaa);
    expected[0] = 0xa8; /* Clear only known 1 bit 1 in ECC step0. */
    raw_page_write(fd, expected, oob_before, target); /* 2048 data + saved 64 OOB. */
    close_checked(fd);

    stage = "raw-data-and-OOB-proof";
    fd = open_device(O_RDONLY);
    filemode(fd, MTD_FILE_MODE_RAW);
    page_read(fd, page, target);
    require(!memcmp(page, expected, PAGE), "raw-page-not-exact-one-bit-pattern");
    read_oob(fd, target, oob_after);
    require(!memcmp(oob_before, oob_after, OOB), "OOB-changed");
    close_checked(fd);

    stage = "normal-bytes-plus-ECC-correction";
    fd = open_device(O_RDONLY); /* A new open, explicitly NORMAL after RAW close. */
    filemode(fd, MTD_FILE_MODE_NORMAL);
    struct mtd_ecc_stats before = stats(fd);
    require(before.failed == 0 && before.corrected == 0,
            "unexpected-pre-observation-ECC-counter");
    ssize_t returned = page_read(fd, page, target);
    struct mtd_ecc_stats after = stats(fd);
    require(after.failed == before.failed, "correctable-read-increased-failed");
    require(after.corrected > before.corrected, "normal-read-did-not-increase-corrected");
    all_bytes(page, PAGE, 0xaa); /* ECC must restore the original seed pattern. */
    device_identity(fd);
    close_checked(fd);
    stage = "final-admission";
    environment();
    device_identity(lockfd);
    close_checked(lockfd);
    alarm(0);

    printf("{\"schema\":\"AM2-QEMU-nandsim-correctable-ECC-premise/v1\","
           "\"accepted\":true,\"device\":\"/dev/mtd2\",\"page\":\"%s\","
           "\"page_offset\":%" PRIu64 ",\"fresh_erased_data_bytes\":%u,"
           "\"fresh_erased_OOB_bytes\":%u,\"normal_seed_written_bytes\":%u,"
           "\"normal_seed_verified_bytes\":%u,\"raw_rewrite_bytes\":%u,"
           "\"cleared_bit_positions_in_byte0\":[1],\"raw_bit_errors\":1,"
           "\"original_byte0\":170,\"corrupted_byte0\":168,"
           "\"raw_data_exact\":true,\"OOB_equal\":true,\"OOB_hex\":\"",
           selection, (uint64_t)target, (unsigned)WINDOW,
           (unsigned)((WINDOW / PAGE) * OOB), (unsigned)WINDOW,
           (unsigned)WINDOW, (unsigned)PAGE);
    for (size_t i = 0; i < OOB; ++i) printf("%02x", oob_before[i]);
    printf("\",\"normal_read_returned\":%zd,\"before_failed\":%u,"
           "\"after_failed\":%u,\"failed_delta\":%u,\"before_corrected\":%u,"
           "\"after_corrected\":%u,\"corrected_delta\":%u,\"normal_data_restored\":true,"
           "\"hardware_or_production_qualification\":false}\n",
           returned, before.failed, after.failed, after.failed - before.failed,
           before.corrected, after.corrected, after.corrected - before.corrected);
    return fflush(stdout) || ferror(stdout) ? 1 : 0;
}
