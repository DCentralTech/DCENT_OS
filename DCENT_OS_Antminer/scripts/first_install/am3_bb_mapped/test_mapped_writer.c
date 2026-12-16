/* SPDX-License-Identifier: GPL-3.0-only
 * Ordinary RAM NAND model only; no devices, paths, process or network APIs.
 */
#include "mapped_writer.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct nand {
    uint8_t *data;
    uint8_t bad[BBB_PART_BLOCKS];
    unsigned observes, reads, erases, programs;
    unsigned map_changes_at, erase_fails_at, program_fails_at, read_fails_at;
    unsigned lying_program_at, collateral_at;
};
static int observe(void *context, uint8_t *out)
{
    struct nand *n = context;
    n->observes++;
    if (n->observes == n->map_changes_at) n->bad[767] ^= 1;
    memcpy(out, n->bad, sizeof(n->bad));
    return 0;
}
static int read_page(void *context, uint32_t offset, uint8_t *out)
{
    struct nand *n = context;
    assert(offset % BBB_PAGE_BYTES == 0 && offset <= BBB_PART_BLOCKS * BBB_BLOCK_BYTES - BBB_PAGE_BYTES);
    assert(!n->bad[offset / BBB_BLOCK_BYTES]);
    if (++n->reads == n->read_fails_at) return -1;
    memcpy(out, n->data + offset, BBB_PAGE_BYTES);
    return 0;
}
static int erase(void *context, uint32_t offset)
{
    struct nand *n = context;
    assert(offset % BBB_BLOCK_BYTES == 0 && offset < BBB_PART_BLOCKS * BBB_BLOCK_BYTES);
    assert(!n->bad[offset / BBB_BLOCK_BYTES]);
    n->erases++;
    memset(n->data + offset, 255, BBB_BLOCK_BYTES);
    return n->erases == n->erase_fails_at ? -1 : 0;
}
static int program(void *context, uint32_t offset, const uint8_t *in)
{
    struct nand *n = context;
    assert(offset % BBB_PAGE_BYTES == 0 && offset <= BBB_PART_BLOCKS * BBB_BLOCK_BYTES - BBB_PAGE_BYTES);
    assert(!n->bad[offset / BBB_BLOCK_BYTES]);
    n->programs++;
    if (n->programs == n->program_fails_at) return -1;
    if (n->programs != n->lying_program_at) memcpy(n->data + offset, in, BBB_PAGE_BYTES);
    if (n->programs == n->collateral_at) n->data[BBB_BLOCK_BYTES] ^= 1;
    return 0;
}
static struct nand fixture(void)
{
    struct nand n = {0};
    n.data = malloc(BBB_PART_BLOCKS * BBB_BLOCK_BYTES);
    assert(n.data);
    for (unsigned i = 0; i < BBB_PART_BLOCKS; i++)
        memset(n.data + i * BBB_BLOCK_BYTES, (int)(i % 251), BBB_BLOCK_BYTES);
    /* Include a leading bad block, an 8 MiB-boundary bad block and a cluster. */
    n.bad[0] = n.bad[64] = n.bad[65] = n.bad[66] = n.bad[767] = 1;
    return n;
}
static void capture(const struct nand *n, const struct bbb_map_plan *p, uint8_t *out)
{
    for (unsigned i = 0; i < BBB_PAYLOAD_BLOCKS; i++)
        memcpy(out + i * BBB_BLOCK_BYTES, n->data + p->physical[i] * BBB_BLOCK_BYTES, BBB_BLOCK_BYTES);
}
static void unchanged_outside_map(const struct nand *n, const struct bbb_map_plan *p)
{
    for (unsigned i = 0; i < BBB_PART_BLOCKS; i++) {
        int touched = 0;
        for (unsigned j = 0; j < BBB_PAYLOAD_BLOCKS; j++) if (p->physical[j] == i) touched = 1;
        if (!touched)
            for (unsigned j = 0; j < BBB_BLOCK_BYTES; j++)
                assert(n->data[i * BBB_BLOCK_BYTES + j] == i % 251);
    }
}
static int replace(struct nand *n, const struct bbb_map_plan *p,
                   const uint8_t *before, const uint8_t *after, struct bbb_map_progress *progress)
{
    struct bbb_map_io io = {n, observe, read_page, erase, program};
    return bbb_map_replace(p, before, BBB_PAYLOAD_BYTES, after, BBB_PAYLOAD_BYTES, &io, progress);
}
int main(void)
{
    uint8_t *before = malloc(BBB_PAYLOAD_BYTES), *after = malloc(BBB_PAYLOAD_BYTES),
            *observed_bytes = malloc(BBB_PAYLOAD_BYTES);
    assert(before && after && observed_bytes);
    for (unsigned i = 0; i < BBB_PAYLOAD_BYTES; i++) after[i] = (uint8_t)(i * 17u + i / BBB_PAGE_BYTES);
    struct bbb_map_plan plan;
    struct bbb_map_progress progress;
    unsigned cases = 0;
    struct nand n = fixture();
    assert(!bbb_map_prepare(&plan, n.bad));
    /* Independent resident-style skip walk must read the new full payload. */
    unsigned logical = 0;
    for (unsigned physical = 0; logical < BBB_PAYLOAD_BLOCKS; physical++)
        if (!n.bad[physical]) assert(plan.physical[logical++] == physical);
    assert(plan.physical[0] == 1 && plan.physical[63] == 67 && plan.physical[255] == 259);
    capture(&n, &plan, before);
    assert(!replace(&n, &plan, before, after, &progress));
    assert(progress.erased_blocks == 256 && progress.programmed_pages == 16384 &&
           progress.verified_pages == 16384 && progress.final_verified_pages == 16384);
    capture(&n, &plan, observed_bytes);
    assert(!memcmp(after, observed_bytes, BBB_PAYLOAD_BYTES));
    unchanged_outside_map(&n, &plan);
    assert(!replace(&n, &plan, after, before, &progress));
    capture(&n, &plan, observed_bytes);
    assert(!memcmp(before, observed_bytes, BBB_PAYLOAD_BYTES));
    unchanged_outside_map(&n, &plan);
    cases += 2;
    free(n.data);

    /* Reject bad/unknown maps and altered addresses without device mutation. */
    uint8_t map[BBB_PART_BLOCKS];
    memset(map, 1, sizeof(map));
    memset(map, 0, BBB_PAYLOAD_BLOCKS - 1);
    assert(bbb_map_prepare(&plan, map) == BBB_MAP_CAPACITY); cases++;
    memset(map, 0, sizeof(map)); map[767] = 2;
    assert(bbb_map_prepare(&plan, map) == BBB_MAP_UNKNOWN); cases++;
    memset(map, 0, sizeof(map));
    assert(!bbb_map_prepare(&plan, map) && plan.physical[255] == 255); cases++;
    memset(map, 1, 512); memset(map + 512, 0, 256);
    assert(!bbb_map_prepare(&plan, map) && plan.physical[0] == 512 && plan.physical[255] == 767); cases++;
    for (unsigned fault = 0; fault < 11; fault++) {
        n = fixture();
        assert(!bbb_map_prepare(&plan, n.bad));
        capture(&n, &plan, before);
        int wanted;
        switch (fault) {
        case 0: before[BBB_PAYLOAD_BYTES - 1] ^= 1; wanted = BBB_MAP_STALE; break;
        case 1: n.map_changes_at = 1; wanted = BBB_MAP_CHANGED; break;
        case 2: n.map_changes_at = 3; wanted = BBB_MAP_CHANGED; break;
        case 3: n.erase_fails_at = 1; wanted = BBB_MAP_ERASE; break;
        case 4: n.program_fails_at = 2; wanted = BBB_MAP_PROGRAM; break;
        case 5: n.lying_program_at = 2; wanted = BBB_MAP_VERIFY; break;
        case 6: n.read_fails_at = 16384; wanted = BBB_MAP_READ; break;
        case 7: n.read_fails_at = 16385; wanted = BBB_MAP_READ; break;
        case 8: n.collateral_at = 16384; wanted = BBB_MAP_VERIFY; break;
        case 9: plan.physical[255] = 768; wanted = BBB_MAP_ARGUMENT; break;
        default: n.map_changes_at = 259; wanted = BBB_MAP_CHANGED; break;
        }
        assert(replace(&n, &plan, before, after, &progress) == wanted);
        if (fault == 0 || fault == 1 || fault == 6 || fault == 9)
            assert(!n.erases && !n.programs && !progress.destination_may_have_changed);
        else
            assert(progress.destination_may_have_changed);
        if (fault == 3) assert(progress.erase_attempts == 1 && !progress.erased_blocks);
        if (fault == 2) assert(n.erases == 1);
        if (fault == 4 || fault == 5) {
            /* Explicit fresh capture + exact old map can restore a partial write. */
            capture(&n, &plan, observed_bytes);
            n.program_fails_at = n.lying_program_at = 0;
            assert(!replace(&n, &plan, observed_bytes, before, &progress));
            capture(&n, &plan, observed_bytes);
            assert(!memcmp(before, observed_bytes, BBB_PAYLOAD_BYTES));
        }
        if (fault != 9) unchanged_outside_map(&n, &plan);
        free(n.data);
        cases++;
    }
    /* Actual read-only capture; independently computed resident skip bytes. */
    for (unsigned fault = 0; fault < 9; fault++) {
        n = fixture();
        assert(!bbb_map_prepare(&plan, n.bad));
        capture(&n, &plan, before);
        memset(observed_bytes, 0xa5, BBB_PAYLOAD_BYTES);
        struct bbb_map_io io = {&n, observe, read_page, NULL, NULL};
        unsigned pages = 99;
        size_t size = BBB_PAYLOAD_BYTES;
        int wanted = BBB_MAP_OK;
        switch (fault) {
        case 0: break;
        case 1: n.map_changes_at = 1; wanted = BBB_MAP_CHANGED; break;
        case 2: n.map_changes_at = 2; wanted = BBB_MAP_CHANGED; break;
        case 3: n.read_fails_at = 1; wanted = BBB_MAP_READ; break;
        case 4: n.read_fails_at = 16384; wanted = BBB_MAP_READ; break;
        case 5: plan.physical[255] = 768; wanted = BBB_MAP_ARGUMENT; break;
        case 6: io.read = NULL; wanted = BBB_MAP_ARGUMENT; break;
        case 7: size--; wanted = BBB_MAP_ARGUMENT; break;
        default: plan.bad[767] = 2; wanted = BBB_MAP_UNKNOWN; break;
        }
        assert(bbb_map_capture(&plan, observed_bytes, size, &io, &pages) == wanted);
        assert(!n.erases && !n.programs);
        for (unsigned i = 0; i < BBB_PART_BLOCKS; i++)
            for (unsigned j = 0; j < BBB_BLOCK_BYTES; j++)
                assert(n.data[i * BBB_BLOCK_BYTES + j] == i % 251);
        if (fault == 0 || fault == 2) {
            assert(pages == 16384 && n.reads == 16384 && n.observes == 2);
            assert(!memcmp(observed_bytes, before, BBB_PAYLOAD_BYTES));
            /* Complete bytes plus a changed map STILL refuse capture. */
            assert((wanted == BBB_MAP_OK) == (fault == 0));
        } else if (fault == 4) {
            assert(pages == 16383 && n.reads == 16384 && n.observes == 1);
        } else {
            assert(!pages);
            if (fault >= 5) assert(!n.reads && !n.observes);
        }
        free(n.data);
        cases++;
    }
    free(observed_bytes); free(after); free(before);
    printf("%u mapped-writer cases passed; RAM fixtures only\n", cases);
    return 0;
}
