/* SPDX-License-Identifier: GPL-3.0-only */
#include "mapped_writer.h"
#include <string.h>

int bbb_map_prepare(struct bbb_map_plan *out, const uint8_t bad[BBB_PART_BLOCKS])
{
    struct bbb_map_plan plan;
    unsigned selected = 0;
    if (!out || !bad) return BBB_MAP_ARGUMENT;
    memset(&plan, 0, sizeof(plan));
    for (unsigned i = 0; i < BBB_PART_BLOCKS; i++) {
        if (bad[i] > 1) return BBB_MAP_UNKNOWN;
        plan.bad[i] = bad[i];
        if (!bad[i] && selected < BBB_PAYLOAD_BLOCKS)
            plan.physical[selected++] = (uint16_t)i;
    }
    if (selected != BBB_PAYLOAD_BLOCKS) return BBB_MAP_CAPACITY;
    *out = plan;
    return BBB_MAP_OK;
}

static int observed(const struct bbb_map_plan *plan, const struct bbb_map_io *io)
{
    uint8_t bad[BBB_PART_BLOCKS];
    memset(bad, 2, sizeof(bad));
    if (io->observe(io->context, bad)) return BBB_MAP_CHANGED;
    if (memcmp(bad, plan->bad, sizeof(bad))) return BBB_MAP_CHANGED;
    return BBB_MAP_OK;
}

int bbb_map_capture(const struct bbb_map_plan *plan, uint8_t *output,
                    size_t output_bytes, const struct bbb_map_io *io,
                    unsigned *captured_pages)
{
    struct bbb_map_plan derived;
    int error;
    if (!captured_pages) return BBB_MAP_ARGUMENT;
    *captured_pages = 0;
    if (!plan || !output || output_bytes != BBB_PAYLOAD_BYTES || !io ||
        !io->observe || !io->read) return BBB_MAP_ARGUMENT;
    error = bbb_map_prepare(&derived, plan->bad);
    if (error) return error;
    if (memcmp(derived.physical, plan->physical, sizeof(derived.physical)))
        return BBB_MAP_ARGUMENT;
    error = observed(plan, io);
    if (error) return error;
    for (unsigned logical = 0; logical < BBB_PAYLOAD_BLOCKS; logical++) {
        uint32_t base = (uint32_t)plan->physical[logical] * BBB_BLOCK_BYTES;
        for (unsigned at = 0; at < BBB_BLOCK_BYTES; at += BBB_PAGE_BYTES) {
            if (io->read(io->context, base + at,
                         output + logical * BBB_BLOCK_BYTES + at)) return BBB_MAP_READ;
            (*captured_pages)++;
        }
    }
    return observed(plan, io);
}

int bbb_map_replace(const struct bbb_map_plan *plan, const uint8_t *expected,
                    size_t expected_bytes, const uint8_t *replacement,
                    size_t replacement_bytes, const struct bbb_map_io *io,
                    struct bbb_map_progress *progress)
{
    struct bbb_map_plan derived;
    uint8_t page[BBB_PAGE_BYTES];
    int error;
    if (!progress) return BBB_MAP_ARGUMENT;
    memset(progress, 0, sizeof(*progress));
    if (!plan || !expected || !replacement || !io || !io->observe ||
        !io->read || !io->erase || !io->program ||
        expected_bytes != BBB_PAYLOAD_BYTES || replacement_bytes != BBB_PAYLOAD_BYTES)
        return BBB_MAP_ARGUMENT;
    error = bbb_map_prepare(&derived, plan->bad);
    if (error) return error;
    if (memcmp(derived.physical, plan->physical, sizeof(derived.physical)))
        return BBB_MAP_ARGUMENT;
    error = observed(plan, io);
    if (error) return error;
    /* Compare every block we intend to change before the first erase. */
    for (unsigned logical = 0; logical < BBB_PAYLOAD_BLOCKS; logical++) {
        uint32_t base = (uint32_t)plan->physical[logical] * BBB_BLOCK_BYTES;
        for (unsigned at = 0; at < BBB_BLOCK_BYTES; at += BBB_PAGE_BYTES) {
            if (io->read(io->context, base + at, page)) return BBB_MAP_READ;
            if (memcmp(page, expected + logical * BBB_BLOCK_BYTES + at, sizeof(page)))
                return BBB_MAP_STALE;
        }
    }
    for (unsigned logical = 0; logical < BBB_PAYLOAD_BLOCKS; logical++) {
        uint32_t base = (uint32_t)plan->physical[logical] * BBB_BLOCK_BYTES;
        error = observed(plan, io);
        if (error) return error;
        progress->erase_attempts++;
        /* An erase error can still leave changed cells. */
        progress->destination_may_have_changed = 1;
        if (io->erase(io->context, base)) return BBB_MAP_ERASE;
        progress->erased_blocks++;
        for (unsigned at = 0; at < BBB_BLOCK_BYTES; at += BBB_PAGE_BYTES) {
            const uint8_t *data = replacement + logical * BBB_BLOCK_BYTES + at;
            if (io->program(io->context, base + at, data)) return BBB_MAP_PROGRAM;
            progress->programmed_pages++;
            if (io->read(io->context, base + at, page)) return BBB_MAP_READ;
            if (memcmp(page, data, sizeof(page))) return BBB_MAP_VERIFY;
            progress->verified_pages++;
        }
    }
    error = observed(plan, io);
    if (error) return error;
    /* Later page/block programming must not silently disturb earlier bytes. */
    for (unsigned logical = 0; logical < BBB_PAYLOAD_BLOCKS; logical++) {
        uint32_t base = (uint32_t)plan->physical[logical] * BBB_BLOCK_BYTES;
        for (unsigned at = 0; at < BBB_BLOCK_BYTES; at += BBB_PAGE_BYTES) {
            if (io->read(io->context, base + at, page)) return BBB_MAP_READ;
            if (memcmp(page, replacement + logical * BBB_BLOCK_BYTES + at, sizeof(page)))
                return BBB_MAP_VERIFY;
            progress->final_verified_pages++;
        }
    }
    return observed(plan, io);
}
