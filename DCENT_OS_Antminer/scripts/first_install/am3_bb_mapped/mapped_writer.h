/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef DCENT_BBB_MAPPED_WRITER_H
#define DCENT_BBB_MAPPED_WRITER_H
#include <stddef.h>
#include <stdint.h>

#define BBB_BLOCK_BYTES 131072u
#define BBB_PAGE_BYTES 2048u
#define BBB_PART_BLOCKS 768u
#define BBB_PAYLOAD_BLOCKS 256u
#define BBB_PAYLOAD_BYTES (BBB_PAYLOAD_BLOCKS * BBB_BLOCK_BYTES)

/* Relative to the authenticated nvdata partition at physical 0x02000000.
 * Map bytes are exactly 0 (known good) or 1 (known bad); no unknown state.
 * This core neither acquires devices nor supplies transaction authority.
 */
struct bbb_map_plan {
    uint8_t bad[BBB_PART_BLOCKS];
    uint16_t physical[BBB_PAYLOAD_BLOCKS];
};
struct bbb_map_io {
    void *context;
    int (*observe)(void *, uint8_t bad[BBB_PART_BLOCKS]);
    int (*read)(void *, uint32_t offset, uint8_t page[BBB_PAGE_BYTES]);
    int (*erase)(void *, uint32_t offset);
    int (*program)(void *, uint32_t offset, const uint8_t page[BBB_PAGE_BYTES]);
};
enum bbb_map_result {
    BBB_MAP_OK = 0, BBB_MAP_ARGUMENT, BBB_MAP_UNKNOWN, BBB_MAP_CAPACITY,
    BBB_MAP_CHANGED, BBB_MAP_READ, BBB_MAP_STALE, BBB_MAP_ERASE,
    BBB_MAP_PROGRAM, BBB_MAP_VERIFY
};
struct bbb_map_progress {
    unsigned erase_attempts, erased_blocks, programmed_pages, verified_pages, final_verified_pages;
    int destination_may_have_changed;
};

int bbb_map_prepare(struct bbb_map_plan *, const uint8_t bad[BBB_PART_BLOCKS]);
/* Read the selected good blocks without any erase/program callbacks. The
 * outer owner authenticates identity/geometry, holds its transaction/device
 * exclusion, and supplies non-overlapping immutable plan/IO and output storage.
 * The complete map is observed before and after reading. Only BBB_MAP_OK makes
 * the entire output a capture candidate; discard ALL output after any failure,
 * even when captured_pages equals the complete payload length. Successful
 * capture is not durable backup, source/unit authority, or write admission.
 */
int bbb_map_capture(const struct bbb_map_plan *, uint8_t *output, size_t,
                    const struct bbb_map_io *, unsigned *captured_pages);
/* Caller owns an exclusive device/transaction lock for this entire call,
 * authenticates partition identity/geometry, signed payload, current-boot
 * confirmation and independent durable backup before invoking it. The
 * expected/replacement buffers each contain precisely 32 MiB of mapped bytes,
 * and all caller-owned plan/input bytes remain immutable during the operation.
 * A failure is never retried by the core. After a partial failure, a separately
 * authorized restore uses a fresh observed before-image and the durable old
 * backup; it must keep the exact original map. No bad block is erased/programmed.
 */
int bbb_map_replace(const struct bbb_map_plan *, const uint8_t *expected, size_t,
                    const uint8_t *replacement, size_t, const struct bbb_map_io *,
                    struct bbb_map_progress *);
#endif
