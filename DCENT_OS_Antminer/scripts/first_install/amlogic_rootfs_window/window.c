/* SPDX-License-Identifier: GPL-3.0-only */
#include "window.h"

#include <string.h>

static void expected_page(unsigned char *page, const unsigned char *payload,
                          size_t payload_bytes, size_t offset, uint32_t page_bytes)
{
    size_t take = offset < payload_bytes ? payload_bytes - offset : 0;
    if (take > page_bytes)
        take = page_bytes;
    memset(page, 0xff, page_bytes);
    if (take)
        memcpy(page, payload + offset, take);
}

int aml_replace_window(const struct aml_window_io *io, const void *payload,
                       size_t bytes, struct aml_window_result *result)
{
    unsigned char expected[AML_MAX_PAGE_BYTES], observed[AML_MAX_PAGE_BYTES];
    uint32_t physical, page_bytes;

    if (!result)
        return -1;
    *result = (struct aml_window_result){.phase = AML_WINDOW_ADMISSION};
    if (!io || !io->is_bad || !io->erase || !io->program || !io->read ||
        !payload || !bytes || bytes > AML_ROOTFS_BYTES ||
        !aml_valid_page_bytes(io->page_bytes))
        return -1;
    page_bytes = io->page_bytes;

    for (physical = AML_ROOTFS_FIRST; physical < AML_ROOTFS_END; physical += AML_ERASE_BYTES) {
        result->physical = physical;
        if (io->is_bad(io->context, physical) != 0)
            return -1;
    }

    result->phase = AML_WINDOW_ERASE;
    for (physical = AML_ROOTFS_FIRST; physical < AML_ROOTFS_END; physical += AML_ERASE_BYTES) {
        result->physical = physical;
        if (io->is_bad(io->context, physical) != 0)
            return -1;
        ++result->erase_calls;
        if (io->erase(io->context, physical))
            return -1;
    }

    result->phase = AML_WINDOW_PROGRAM;
    for (physical = AML_ROOTFS_FIRST; physical - AML_ROOTFS_FIRST < bytes; physical += page_bytes) {
        result->physical = physical;
        if (physical % AML_ERASE_BYTES == 0 && io->is_bad(io->context, physical) != 0)
            return -1;
        expected_page(expected, payload, bytes, physical - AML_ROOTFS_FIRST, page_bytes);
        ++result->program_calls;
        if (io->program(io->context, physical, expected, page_bytes) != (ssize_t)page_bytes)
            return -1;
    }

    result->phase = AML_WINDOW_VERIFY;
    for (physical = AML_ROOTFS_FIRST; physical < AML_ROOTFS_END; physical += page_bytes) {
        result->physical = physical;
        if (physical % AML_ERASE_BYTES == 0 && io->is_bad(io->context, physical) != 0)
            return -1;
        expected_page(expected, payload, bytes, physical - AML_ROOTFS_FIRST, page_bytes);
        if (io->read(io->context, physical, observed, page_bytes) != (ssize_t)page_bytes ||
            memcmp(observed, expected, page_bytes))
            return -1;
        ++result->verified_pages;
    }
    result->phase = AML_WINDOW_COMPLETE;
    result->physical = 0;
    return 0;
}
