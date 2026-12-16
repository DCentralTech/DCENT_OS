/* SPDX-License-Identifier: GPL-3.0-only */
/* Report the signed model configuration while all miner I/O remains idle. */
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

#if (defined(DCENT_BHB42603) + defined(DCENT_BHB42631) + \
     defined(DCENT_BHB42651) + defined(DCENT_BHB42612)) != 1
#error "Specify exactly one supported S19j Pro NoPIC hashboard"
#endif

#if defined(DCENT_BHB42612)
#define HASHBOARD "BHB42612"
#define BOARD_TARGET "am3-bb-s19jpro-plus-nopic"
#define ASICS_PER_CHAIN "120"
#else
#define BOARD_TARGET "am3-bb-s19jpro-nopic"
#define ASICS_PER_CHAIN "126"
#if defined(DCENT_BHB42603)
#define HASHBOARD "BHB42603"
#elif defined(DCENT_BHB42631)
#define HASHBOARD "BHB42631"
#else
#define HASHBOARD "BHB42651"
#endif
#endif

int main(void)
{
    static const char profile[] = BOARD_TARGET "\n" HASHBOARD "\nBM1362\n3\n" ASICS_PER_CHAIN "\n2\n";
    char observed[sizeof(profile)];
    int fd = open("/etc/dcentos/board_target", O_RDONLY | O_NOFOLLOW);
    int ready = fd >= 0 && read(fd, observed, sizeof(observed)) == sizeof(profile) - 1 &&
                memcmp(observed, profile, sizeof(profile) - 1) == 0;
    if (fd >= 0)
        close(fd);

    static const char status[] =
        "DCENT_MODEL_STATUS {\"profile\":\"" BOARD_TARGET "\",\"hashboard\":\"" HASHBOARD "\","
        "\"asic\":\"BM1362\",\"expected_chains\":3,\"expected_asics_per_chain\":" ASICS_PER_CHAIN ","
        "\"detected_chains\":0,\"hashrate_hs\":0,\"state\":\"volatile_idle\"}\n";
    static const char refused[] = "DCENT_MODEL_STATUS {\"state\":\"profile_refused\"}\n";
    const char *message = ready ? status : refused;
    size_t remaining = strlen(message);
    while (remaining) {
        ssize_t written = write(STDOUT_FILENO, message, remaining);
        if (written <= 0)
            break;
        message += written;
        remaining -= written;
    }
    for (;;)
        pause();
}
