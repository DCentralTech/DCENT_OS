/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef DCENT_BBB_MAPPED_MTD_IO_H
#define DCENT_BBB_MAPPED_MTD_IO_H
#include <stdint.h>
#include <sys/stat.h>
#include "mapped_writer.h"

struct bbb_mtd_adapter {
    int fd, bound;
    unsigned access; /* ABI: 1=capture, 2=replace; rebuild all consumers. */
    struct stat identity;
    uint64_t corrected_bits;
};
/* Borrow an exclusively owned, authenticated nvdata partition FD. The outer
 * transaction validates the exact board/partition/sysfs/physical offset and
 * supplies its observed descriptor identity. This API is not source authority.
 * FD ownership stays with the caller; no open/close/unlock/reboot is performed.
 * Neither caller nor another thread may change/duplicate/reuse this FD while
 * bound. Successful binding retains a cooperative exclusive flock until close.
 * A failed bind can also retain an acquired flock or normal-file-mode change;
 * the caller must close its FD on failure. Never unlock a pre-existing lease.
 * Node namespace/access policy and exclusion of other writers belong to that
 * same recovery owner; this library does not change character-node permissions.
 */
int bbb_mtd_bind(struct bbb_mtd_adapter *, int fd, const struct stat *authenticated);
int bbb_mtd_callbacks(struct bbb_mtd_adapter *, struct bbb_map_io *);
/* Capture-only binding: borrowed authenticated O_RDONLY normal-ECC FD.
 * No erase/program callbacks. A failed bind invalidates ALL old capability;
 * outer ownership/exclusion/close-on-failure requirements remain unchanged.
 */
int bbb_mtd_capture_bind(struct bbb_mtd_adapter *, int fd, const struct stat *authenticated);
int bbb_mtd_capture_callbacks(struct bbb_mtd_adapter *, struct bbb_map_io *);
/* Revalidate the borrowed descriptor and NAND geometry; no durability claim.
 * Linux 5.4 mtdchar has no fsync operation (VFS returns EINVAL). Its release
 * callback calls mtd_sync for an RW open. The outer owner must close its write
 * open, preserve transaction exclusion, and independently authenticate/reopen
 * and read back the result before publishing completion. Do not duplicate the
 * write FD: release runs only after its last reference is dropped. Neither
 * close nor a successful readback establishes power-loss durability.
 */
int bbb_mtd_recheck(struct bbb_mtd_adapter *);
#endif
