/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef DCENT_AMLOGIC_ROOTFS_MTD_IO_H
#define DCENT_AMLOGIC_ROOTFS_MTD_IO_H

#include "window.h"

struct aml_mtd_window {
    int fd;
    uint32_t page_bytes;
};

/* Prototype adapter. The owner retains the authorized descriptor. */
int aml_mtd_bind(struct aml_mtd_window *mtd, int fd, struct aml_window_io *io);
int aml_mtd_bind_readonly(struct aml_mtd_window *mtd, int fd, struct aml_window_io *io);

#endif
