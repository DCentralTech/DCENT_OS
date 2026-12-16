/* SPDX-License-Identifier: GPL-3.0-only */
#define _POSIX_C_SOURCE 200809L
#include "mtd_io.h"

#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static const struct {
    const char *name;
    uint32_t size;
} s21_partitions[] = {
    {"bootloader", 0x00200000}, {"tpl", 0x00800000}, {"stock_system", 0x03200000},
    {"stock_config", 0x00500000}, {"overlay", 0x02000000}, {"system", 0x09900000},
};

static int exact_board(void)
{
    FILE *marker = fopen("/etc/dcentos/board_target", "r");
    char line[32];
    int valid;

    if (!marker)
        return 0;
    valid = fgets(line, sizeof line, marker) && !strcmp(line, "am3-s21\n") &&
            fgetc(marker) == EOF && !ferror(marker);
    fclose(marker);
    return valid;
}

static int registered_map(void)
{
    FILE *map = fopen("/proc/mtd", "r");
    char line[128], name[32];
    uint32_t size, erase;
    unsigned index;
    int valid = 0;

    if (!map)
        return 0;
    if (!fgets(line, sizeof line, map) || strcmp(line, "dev:    size   erasesize  name\n"))
        goto done;
    for (unsigned row = 0; row < sizeof s21_partitions / sizeof s21_partitions[0]; ++row) {
        int matched = -1;
        if (!fgets(line, sizeof line, map) ||
            sscanf(line, "mtd%u: %8" SCNx32 " %8" SCNx32 " \"%31[^\"]\" %n",
                   &index, &size, &erase, name, &matched) != 4 ||
            matched < 0 || line[matched] ||
            index != row || size != s21_partitions[row].size ||
            erase != AML_ERASE_BYTES || strcmp(name, s21_partitions[row].name))
            goto done;
    }
    valid = fgetc(map) == EOF && !ferror(map);
done:
    fclose(map);
    return valid;
}

static int report_window(void)
{
    struct aml_mtd_window mtd;
    struct aml_window_io io;
    unsigned bad = 0;
    int fd, state;

    if (!exact_board() || !registered_map()) {
        fputs("The installed S21 identity or six-partition layout differs.\n", stderr);
        return 2;
    }
    fd = open("/dev/mtd5", O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0 || aml_mtd_bind_readonly(&mtd, fd, &io)) {
        if (fd >= 0)
            close(fd);
        fputs("The registered S21 NAND window could not be opened read-only.\n", stderr);
        return 2;
    }
    for (uint32_t offset = AML_ROOTFS_FIRST; offset < AML_ROOTFS_END; offset += AML_ERASE_BYTES) {
        state = io.is_bad(io.context, offset);
        if (state != 0 && state != 1) {
            close(fd);
            fputs("The NAND driver did not return a complete window block map.\n", stderr);
            return 2;
        }
        bad += state;
    }
    if (close(fd))
        return 2;
    printf("{\"schema\":\"dcentos.amlogic-mtd-window-preflight/v1\","
           "\"board_target\":\"am3-s21\",\"page_bytes\":%" PRIu32 ",\"bad_blocks\":%u,"
           "\"window_clean\":%s,\"write_authorized\":false}\n",
           io.page_bytes, bad, bad ? "false" : "true");
    return bad ? 1 : 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "--describe")) {
        printf("{\"schema\":\"dcentos.amlogic-mtd-window-helper/v1\","
               "\"board_target\":\"am3-s21\",\"window_start\":%" PRIu32 ","
               "\"window_bytes\":%" PRIu32 ",\"erase_bytes\":%" PRIu32 ","
               "\"capability\":\"read-only-preflight\"}\n",
               AML_ROOTFS_FIRST, AML_ROOTFS_BYTES, AML_ERASE_BYTES);
        return 0;
    }
    if (argc == 2 && !strcmp(argv[1], "--probe"))
        return report_window();
    fputs("Usage: dcent-s21-mtd-window --describe | --probe\n", stderr);
    return 2;
}
