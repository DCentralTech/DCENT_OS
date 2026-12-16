/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef DCENT_AMLOGIC_ROOTFS_WINDOW_H
#define DCENT_AMLOGIC_ROOTFS_WINDOW_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define AML_ROOTFS_FIRST UINT32_C(0x05100000)
#define AML_ROOTFS_BYTES UINT32_C(0x02800000)
#define AML_ROOTFS_END (AML_ROOTFS_FIRST + AML_ROOTFS_BYTES)
#define AML_ERASE_BYTES UINT32_C(0x00020000)
#define AML_MAX_PAGE_BYTES UINT32_C(16384)

struct aml_window_io {
    void *context;
    uint32_t page_bytes;
    int (*is_bad)(void *context, uint32_t physical);
    int (*erase)(void *context, uint32_t physical);
    ssize_t (*program)(void *context, uint32_t physical, const void *page, size_t bytes);
    ssize_t (*read)(void *context, uint32_t physical, void *page, size_t bytes);
};

enum aml_window_phase {
    AML_WINDOW_COMPLETE,
    AML_WINDOW_ADMISSION,
    AML_WINDOW_ERASE,
    AML_WINDOW_PROGRAM,
    AML_WINDOW_VERIFY,
};

struct aml_window_result {
    enum aml_window_phase phase;
    uint32_t physical;
    unsigned erase_calls;
    unsigned program_calls;
    unsigned verified_pages;
};

static inline int aml_valid_page_bytes(uint32_t bytes)
{
    return bytes >= 512 && bytes <= AML_MAX_PAGE_BYTES && !(bytes & (bytes - 1));
}

/*
 * The owner holds the authorized immutable payload for the complete call.
 * A failure is terminal; a failed mutation call may have changed its target
 * page. Success includes a complete exact-window readback.
 */
int aml_replace_window(const struct aml_window_io *io, const void *payload,
                       size_t bytes, struct aml_window_result *result);

#endif
