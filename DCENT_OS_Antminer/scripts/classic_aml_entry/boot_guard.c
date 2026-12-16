/* SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
 * SPDX-License-Identifier: GPL-3.0-only
 * Returning AAPCS64 application for the exact Classic U-Boot `go` command.
 * Pure RAM computation: no MMIO, SMC, callbacks, NAND or environment writes.
 */
#include "sha256.h"
#include "boot-inputs.h"

static int matches(const u8 *bytes, u64 count, const u8 expected[32]) {
  u8 actual[32];
  u32 different = 0;
  sha256(bytes, count, actual);
  for (u32 i = 0; i < 32; ++i) different |= actual[i] ^ expected[i];
  return different == 0;
}

int dcent_boot_verify(const void *kernel, const void *ramdisk, const void *fdt) {
  if (!matches(kernel, DCENT_KERNEL_BYTES, dcent_kernel_sha)) return 11;
  if (!matches(ramdisk, DCENT_RAMDISK_BYTES, dcent_ramdisk_sha)) return 12;
  if (!matches(fdt, DCENT_FDT_BYTES, dcent_fdt_sha)) return 13;
  return 0;
}

__attribute__((section(".text.entry")))
int dcent_boot_guard(int argc, char *const argv[]) {
  (void)argv;
  if (argc != 1) return 10;
  return dcent_boot_verify((const void *)DCENT_KERNEL_ADDRESS,
                           (const void *)DCENT_RAMDISK_ADDRESS,
                           (const void *)DCENT_FDT_ADDRESS);
}
