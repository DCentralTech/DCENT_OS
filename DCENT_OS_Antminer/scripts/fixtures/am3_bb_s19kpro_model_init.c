/* SPDX-License-Identifier: GPL-3.0-only */
/* A volatile Cortex-A8 model status endpoint on the serial console. */
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

#ifndef MODEL_TARGET
#define MODEL_TARGET "am3-bb-s19kpro"
#endif
#ifndef MODEL_HASHBOARD
#define MODEL_HASHBOARD "BHB56902"
#endif
#ifndef MODEL_ASIC
#define MODEL_ASIC "BM1366"
#endif
#ifndef MODEL_ASICS_PER_CHAIN
#define MODEL_ASICS_PER_CHAIN "77"
#endif
#ifndef MODEL_ADDRESS_INTERVAL
#define MODEL_ADDRESS_INTERVAL "2"
#endif

int main(void)
{
    static const char profile[] = MODEL_TARGET "\n" MODEL_HASHBOARD "\n" MODEL_ASIC "\n3\n"
                                  MODEL_ASICS_PER_CHAIN "\n" MODEL_ADDRESS_INTERVAL "\n";
    char observed[sizeof(profile)];
    int fd = open("/etc/dcentos/board_target", O_RDONLY | O_NOFOLLOW);
    int ready = fd >= 0 && read(fd, observed, sizeof(observed)) == sizeof(profile) - 1 &&
                memcmp(observed, profile, sizeof(profile) - 1) == 0;
    if (fd >= 0)
        close(fd);
    static const char status[] =
        "DCENT_MODEL_STATUS {\"profile\":\"" MODEL_TARGET "\",\"hashboard\":\"" MODEL_HASHBOARD "\","
        "\"asic\":\"" MODEL_ASIC "\",\"expected_chains\":3,\"expected_asics_per_chain\":" MODEL_ASICS_PER_CHAIN ","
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
