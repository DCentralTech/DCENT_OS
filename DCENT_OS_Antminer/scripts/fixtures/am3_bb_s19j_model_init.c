/* SPDX-License-Identifier: GPL-3.0-only */
/* The signed model card has no storage, network, or mining service. */
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

#if defined(DCENT_S19J_PRO_PIC_BHB42621)
#define BOARD_MARKER "am3-bb-s19jpro-pic\nBBCtrl_BHB42601\nBHB42621\n"
#define MODEL_CAPTION "DCENT S19j Pro PIC BBCtrl BHB42621 model"
#elif defined(DCENT_S19J_PRO_A_BHB42601)
#define BOARD_MARKER "am3-bb-s19jpro-a\nBBCtrl_BHB42601_A\n"
#define MODEL_CAPTION "DCENT S19j Pro-A BBCtrl model"
#elif defined(DCENT_S19J_PLUS_BHB42701)
#define BOARD_MARKER "am3-bb-s19j-plus\nBBCtrl_BHB42701\n"
#define MODEL_CAPTION "DCENT S19j+ BBCtrl BHB42701 model"
#else
#define BOARD_MARKER "am3-bb-s19j\n"
#define MODEL_CAPTION "DCENT S19j BBCtrl model"
#endif

int main(void)
{
    static const char target[] = BOARD_MARKER;
    char observed[sizeof(target)];
    int fd = open("/etc/dcentos/board_target", O_RDONLY | O_NOFOLLOW);
    if (fd >= 0 && read(fd, observed, sizeof(observed)) == sizeof(target) - 1 &&
        memcmp(observed, target, sizeof(target) - 1) == 0) {
        static const char ready[] = MODEL_CAPTION ": exact board ready\n";
        (void)write(STDOUT_FILENO, ready, sizeof(ready) - 1);
    } else {
        static const char wrong[] = MODEL_CAPTION ": board marker refused\n";
        (void)write(STDOUT_FILENO, wrong, sizeof(wrong) - 1);
    }
    if (fd >= 0)
        close(fd);
    static const char idle[] = MODEL_CAPTION ": volatile idle\n";
    (void)write(STDOUT_FILENO, idle, sizeof(idle) - 1);
    for (;;)
        pause();
}
