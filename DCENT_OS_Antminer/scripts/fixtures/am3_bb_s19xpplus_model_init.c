/* SPDX-License-Identifier: GPL-3.0-only */
/* Report the identity configured by the signed volatile model card. */
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

int main(void)
{
    static const char profile[] = "am3-bb-s19xpplus\nBHB68707\nBM1368\n3\n108\n2\n";
    char observed[sizeof(profile)];
    int fd = open("/etc/dcentos/board_target", O_RDONLY | O_NOFOLLOW);
    int ready = fd >= 0 && read(fd, observed, sizeof(observed)) == sizeof(profile) - 1 &&
                memcmp(observed, profile, sizeof(profile) - 1) == 0;
    if (fd >= 0)
        close(fd);

    static const char status[] =
        "DCENT_MODEL_STATUS {\"profile\":\"am3-bb-s19xpplus\",\"hashboard\":\"BHB68707\","
        "\"asic\":\"BM1368\",\"expected_chains\":3,\"expected_asics_per_chain\":108,"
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
