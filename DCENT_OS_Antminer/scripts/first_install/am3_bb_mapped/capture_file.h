/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef DCENT_BBB_CAPTURE_FILE_H
#define DCENT_BBB_CAPTURE_FILE_H
#include "mapped_mtd_io.h"

struct bbb_capture_observation {
    int core_result; /* Core outcome only; -1 before entry. */
    unsigned captured_pages;
    uint8_t final_map[BBB_PART_BLOCKS]; /* unknown2 until final complete read */
    uint64_t corrected_bits_before, corrected_bits_after;
    int complete_candidate; /* Admission also requires function return zero. */
};
/* No open, discovery, close, unlink, NAND write or publication. The parent
 * authenticates unit/partition/sysfs/source and holds exclusive transaction,
 * device, file and named-parent ownership. Adapter is capture-bound O_RDONLY;
 * output is its own O_RDWR ordinary0600/root0:0/single-link/exact32MiB tmpfs FD,
 * fully preallocated by the parent (exact65536 allocated512-byte blocks).
 * All plan/adapter/observation/output storage is nonoverlapping and immutable
 * except the documented output/observations; caller forbids concurrent users.
 * Parent must discard ALL output after nonzero return, even full page count.
 * Only after successful unmap and child reap may it hash/publish the RAM file.
 * This candidate is not a durable backup or install/restore capability.
 */
int bbb_capture_to_tmpfs(struct bbb_mtd_adapter *, const struct bbb_map_plan *,
                         int output_fd, struct bbb_capture_observation *);
#endif
