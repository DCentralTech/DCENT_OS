# BBB mapped NAND library

This GPL-3.0 C library implements a compact mapped write for the BBB nvdata
partition. It accepts existing bad blocks when enough known good capacity
remains. It has no command-line entry or installation authority and is not yet
wired into the existing fixed-window helper or a signed transaction profile.

`bbb_map_capture` reads the selected32MiB without write callbacks and compares
all map states before and after. Only a zero result admits a capture candidate;
discard the entire output on failure even when every page was read. The output,
plan, IO structure and page-counter storage must not overlap. The outer owner
must bind the captured map/bytes to the unit and commit a durable backup; this
read alone grants no installation or restore authority.

`mapped_writer` derives the resident bootloader's first-good-block order,
compares the complete expected before-image before erase, rechecks the map,
writes and verifies each page, then verifies the complete payload again. It
preserves bad blocks and the unused tail. Failures never trigger automatic
remapping or write/erase retries.

`mapped_mtd_io` supplies the Linux MTD operations for a descriptor retained by
an authenticated outer recovery owner. It checks identity and geometry, selects
normal ECC mode, detects hidden uncorrectable-ECC reads through counter changes,
and treats partial operations as failures. The caller owns device discovery,
board/sysfs/layout verification, namespace/access policy, durable backup,
source/payload authority, current-boot confirmation and close-on-failure.
The descriptor recheck does not flush the device. Linux 5.4 MTD character
devices lack `fsync`; releasing the caller's RW open invokes `mtd_sync`.
The outer transaction must retain exclusion while closing, authenticating a
new descriptor, and checking readback before reporting completion. No caller
is connected yet; power-loss durability remains unqualified.

The fixed geometry comes from the existing BBB12-part contract in
`dcent_toolbox/core/am3_bb_nand_first_install.py`, the independently observed
resident NAND skip loop, and the first-party32MiB recovery body:

| Value | Meaning |
| --- | --- |
| 128KiB | Erase block |
| 2048B | Page |
| 768 blocks /96MiB | nvdata partition |
| 256 good blocks /32MiB | Exact mapped payload |
| 0x02000000 | Partition's physical chip offset; never added to partition-FD offsets |

Run the host fault tests from `scripts/`:

```sh
python3 -m unittest test_am3_bb_mapped_nand
```

The26 core cases and31 adapter cases run on RAM with fake MTD syscall endpoints;
they require Linux GCC and its sanitizer runtime, not root or a miner. Both
production source files compile separately. Actual ARMv7 object qualification
and the exact kernel ECC contract are documented in
the retained AM3 BeagleBone mapped-MTD implementation report.

The existing [fixed-window helper](../am3_bb_nand_window.c) and its independent
recovery/backup workflow remain the operational path. A new compact backup,
restore schema and signed profile are required before this library can perform
an admitted installation. No license server, activation, mandatory fee or
external runtime service is introduced. Physical NAND, power-loss recovery and
mining are not qualified by the host tests.

Support DCENT_OS development: <https://d-central.tech/fund/>


## Read-only capture API

`bbb_mtd_capture_bind` borrows an authenticated `O_RDONLY` descriptor. Its
callback factory returns only `observe` and `read`; erase/program callbacks are
NULL. A capture-bound adapter cannot use the writer factory or direct writer
callbacks. Every failed bind invalidates old capability, including after a
failed rebind. The original `bbb_mtd_bind` writer API still requires `O_RDWR`.
The adapter layout changed, so rebuild all consumers with the current header.

`bbb_capture_to_tmpfs` captures into a caller-created, fully allocated 32 MiB
ordinary tmpfs file through its borrowed descriptor. It checks root ownership,
0600 mode, one link, exact size/allocation and descriptor identity. A successful
core read is insufficient: final map, device, output and unmap checks must also
pass. Only a zero function return AND `complete_candidate == 1` admit a candidate.
`core_result` describes the core operation; it may remain zero when a later
check fails. Discard the entire output after any failure, including a full page
count. The outer owner retains named-path, source, unit, partition, transaction
and process lifetime authority and must reap any helper before hashing it.

The recovery initializer already mounts tmpfs at `/run`. A private capture
subdirectory there avoids staging both a 32 MiB raw body and a second record on
the SD card. The canonical BBB recovery-card producer currently creates at
least 896 MiB of ext4 data space, but actual free blocks/inodes and all retained
transaction artifacts still require admission. No C43/S9SE filesystem layout
is reused as a BBB claim. The unchanged compact-record publisher retains its
own no-replace/fsync outcome and grants no restore or install authority.

The focused normal test owner has separate existing RW and new capture methods.
Its fake syscall endpoints and HOST RAM establish software behavior only. ARM
objects compile separately with the pinned SDK; no physical capture, restore,
RAM budget or power-loss qualification follows from these tests. No device
lookup, live writer CLI or automatic installer route is supplied by this API.
