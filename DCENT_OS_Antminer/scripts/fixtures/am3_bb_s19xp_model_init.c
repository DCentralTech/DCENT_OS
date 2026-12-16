/* SPDX-License-Identifier: GPL-3.0-only */
/* Report only the identity configured by the signed volatile model card. */
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

#if (defined(DCENT_BHB56801) + defined(DCENT_BHB56802) + defined(DCENT_BHB56804) + defined(DCENT_BHB56804_DASH)) != 1
#error "Specify exactly one supported S19 XP or S19j XP hashboard"
#elif defined(DCENT_BHB56801)
#define HASHBOARD "BHB56801"
#define BOARD_TARGET "am3-bb-s19xp"
#elif defined(DCENT_BHB56802)
#define HASHBOARD "BHB56802"
#define BOARD_TARGET "am3-bb-s19xp"
#elif defined(DCENT_BHB56804_DASH)
#define HASHBOARD "BHB56804-"
#define BOARD_TARGET "am3-bb-s19jxp"
#else
#define HASHBOARD "BHB56804"
#define BOARD_TARGET "am3-bb-s19jxp"
#endif

int main(void)
{
    static const char profile[] = BOARD_TARGET "\n" HASHBOARD "\nBM1366\n3\n110\n2\n";
    char observed[sizeof(profile)];
    int fd = open("/etc/dcentos/board_target", O_RDONLY | O_NOFOLLOW);
    int ready = fd >= 0 && read(fd, observed, sizeof(observed)) == sizeof(profile) - 1 &&
                memcmp(observed, profile, sizeof(profile) - 1) == 0;
    if (fd >= 0)
        close(fd);

    static const char status[] =
        "DCENT_MODEL_STATUS {\"profile\":\"" BOARD_TARGET "\",\"hashboard\":\"" HASHBOARD "\","
        "\"asic\":\"BM1366\",\"expected_chains\":3,\"expected_asics_per_chain\":110,"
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
