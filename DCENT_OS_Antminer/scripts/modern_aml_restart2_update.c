/* SPDX-License-Identifier: GPL-3.0-only
 * Explicit Linux RESTART2("update") caller for the measured AML kernel route.
 * This is a userspace tool, separate from U-Boot's reboot command or BusyBox.
 * Tests link a first-party syscall recorder in place of the real assembly.
 */
#include <errno.h>
#include <stdio.h>
#include <string.h>

extern long dcent_restart2_syscall(unsigned long magic1, unsigned long magic2,
                                 unsigned long command, const char *reason);

static long request_update(void) {
    return dcent_restart2_syscall(0xfee1deadUL, 0x28121969UL, 0xa1b2c3d4UL, "update");
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--describe") == 0) {
        puts("{\"operation\":\"Linux RESTART2\",\"architecture\":\"AArch64\","
             "\"syscall_number\":142,\"magic1\":\"0xfee1dead\",\"magic2\":\"0x28121969\","
             "\"command\":\"0xa1b2c3d4\",\"reason\":\"update\",\"reboot_requested\":false}");
        return 0;
    }
    if (argc != 2 || strcmp(argv[1], "--reboot-update") != 0) {
        fputs("Usage: dcent-aml-restart2-update --describe | --reboot-update\n"
              "--describe prints the ABI without requesting a reboot.\n"
              "--reboot-update requests Linux RESTART2(\"update\"). Use the matching SD/controller profile.\n",
              stderr);
        return 64;
    }
    /* Direct Linux syscall errors are negative errno values. No libc errno
     * wrapper is involved, and a returned zero never becomes a boot success. */
    long result = request_update();
    if (result < 0 && result >= -4095) {
        errno = (int)-result;
        fprintf(stderr, "RESTART2 update failed: errno=%d (%s)\n", errno, strerror(errno));
    } else {
        fputs("RESTART2 update returned unexpectedly; no reboot completion is established\n", stderr);
    }
    return 1;
}
