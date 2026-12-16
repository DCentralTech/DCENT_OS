/* SPDX-License-Identifier: GPL-3.0-only */
/* A signed Linux CPU model with no access to miner interfaces. */
#include <fcntl.h>
#include <string.h>
#include <sys/reboot.h>
#include <unistd.h>

#if defined(__aarch64__)
#define BOARD "cv1835-s19xpplus"
#elif defined(__arm__)
#define BOARD "am2-s19xpplus"
#else
#error "Build for ARM or AArch64"
#endif

int main(void)
{
    static const char identity[] = BOARD "\nBHB68707\nBM1368\n3\n108\n2\nAPW11A\n";
    char observed[sizeof(identity)];
    int fd = open("/model-identity", O_RDONLY | O_NOFOLLOW);
    int exact = fd >= 0 && read(fd, observed, sizeof(observed)) == sizeof(identity) - 1 &&
                memcmp(observed, identity, sizeof(identity) - 1) == 0;
    if (fd >= 0)
        close(fd);

    static const char ready[] = "DCENT_MODEL_STATUS " BOARD " BHB68707 BM1368 VOLATILE_IDLE chains=0 hashrate=0\n";
    static const char refused[] = "DCENT_MODEL_STATUS PROFILE_REFUSED\n";
    const char *output = exact ? ready : refused;
    size_t length = strlen(output);
    while (length) {
        ssize_t written = write(STDOUT_FILENO, output, length);
        if (written <= 0)
            break;
        output += written;
        length -= written;
    }
    (void)reboot(RB_POWER_OFF);
    for (;;)
        pause();
}
