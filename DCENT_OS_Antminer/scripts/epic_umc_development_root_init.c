/* SPDX-License-Identifier: GPL-3.0-only */
/* Read-only ePIC UMC development root entry point. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/sysmacros.h>
#include <sys/utsname.h>
#include <sys/vfs.h>
#include <unistd.h>

#ifndef EPIC_DISK_ROOT
#error EPIC_DISK_ROOT must name the generated root GPT partition
#endif

static const char root_marker[] = "dcent.epic_root=umc-v1284";
static int model;
static int verified_ram;

static void emit(const char *message)
{
    if (model) {
        register int operation __asm__("r0") = 4; /* SYS_WRITE0 */
        register const char *text __asm__("r1") = message;
        __asm__ volatile("svc 0x123456" : "+r"(operation) : "r"(text) : "memory");
    } else {
        fputs(message, stderr);
    }
}

static void halt(const char *message)
{
    emit(message);
    if (model)
        reboot(RB_AUTOBOOT);
    for (;;)
        pause();
}

static int root_selected(void)
{
    char cmdline[4096];
    int fd = open("/proc/cmdline", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return 0;
    ssize_t length = read(fd, cmdline, sizeof(cmdline) - 1);
    close(fd);
    if (length < 1 || length == (ssize_t)(sizeof(cmdline) - 1))
        return 0;
    cmdline[length] = '\0';
    unsigned int roots = 0, markers = 0, exact_marker = 0, ram = 0, sd = 0;
    unsigned int model_flags = 0, exact_model = 0, ram_flags = 0, exact_ram = 0;
    char *state;
    for (char *arg = strtok_r(cmdline, " \t\n", &state); arg;
         arg = strtok_r(NULL, " \t\n", &state)) {
        roots += !strncmp(arg, "root=", 5);
        markers += !strncmp(arg, "dcent.epic_root=", 16);
        exact_marker += !strcmp(arg, root_marker);
        ram += !strcmp(arg, "root=/dev/ram0");
        sd += !strcmp(arg, EPIC_DISK_ROOT);
        model_flags += !strncmp(arg, "dcent.epic_qemu=", sizeof("dcent.epic_qemu=") - 1);
        exact_model += !strcmp(arg, "dcent.epic_qemu=1");
        ram_flags += !strncmp(arg, "dcent.epic_ram_root=", sizeof("dcent.epic_ram_root=") - 1);
        exact_ram += !strcmp(arg, "dcent.epic_ram_root=1");
    }
    model = model_flags == 1 && exact_model == 1 && ram == 1;
    verified_ram = ram_flags == 1 && exact_ram == 1 && ram == 1;
    if (roots != 1 || markers != 1 || exact_marker != 1)
        return 0;
    if (ram == 1)
        return model_flags == (unsigned int)model && ram_flags == (unsigned int)verified_ram
            && (model || verified_ram);
    return sd == 1 && model_flags == 0 && ram_flags == 0;
}

int main(int argc, char **argv)
{
    if (!strcmp(argv[0], "/bin/epic-root-log") && argc == 2) {
        model = getenv("DCENT_EPIC_MODEL") != NULL;
        emit(argv[1]);
        emit("\n");
        return 0;
    }
    if (getpid() != 1)
        return 2;
    if (mount("proc", "/proc", "proc", MS_NODEV | MS_NOEXEC | MS_NOSUID | MS_RDONLY, NULL)
        && errno != EBUSY)
        halt("DCENT_EPIC_ROOT_REFUSED proc\n");
    if (!root_selected())
        halt("DCENT_EPIC_ROOT_REFUSED boot role\n");

    struct stat root;
    struct statfs filesystem;
    struct statvfs mount_options;
    struct utsname kernel;
    int ram_root = model || verified_ram;
    if (stat("/", &root) || statfs("/", &filesystem) || statvfs("/", &mount_options)
        || uname(&kernel) || strcmp(kernel.machine, "armv7l") || filesystem.f_type != 0xef53
        || !(mount_options.f_flag & ST_RDONLY) || major(root.st_dev) != (ram_root ? 1U : 179U)
        || (ram_root && minor(root.st_dev) != 0))
        halt("DCENT_EPIC_ROOT_REFUSED readonly EXT filesystem source\n");

    char evidence[192];
    snprintf(evidence, sizeof(evidence), "DCENT_EPIC_ROOT_READY %s readonly ext device=%u:%u %s\n",
             verified_ram ? "verified-sd-ram" : (model ? "ram-block-model" : "sd-block"),
             major(root.st_dev), minor(root.st_dev), kernel.release);
    emit(evidence);
    if (model)
        setenv("DCENT_EPIC_MODEL", "1", 1);
    else
        unsetenv("DCENT_EPIC_MODEL");
    execl("/bin/busybox", "busybox", "sh", "/usr/libexec/epic-root-management", (char *)0);
    halt("DCENT_EPIC_ROOT_REFUSED exec\n");
}
