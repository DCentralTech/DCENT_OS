/* SPDX-License-Identifier: GPL-3.0-only */
/* Guest test transport for the fixed status endpoint. Only AF_UNIX reaches Linux. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <stddef.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

int socket(int domain, int type, int protocol)
{
    if (domain != AF_INET || type != SOCK_STREAM || protocol != 0) {
        errno = EAFNOSUPPORT;
        return -1;
    }
    int fd = syscall(SYS_socket, AF_UNIX, SOCK_STREAM, 0);
    if (fd >= 0)
        (void)write(STDERR_FILENO, "B8 Unix socket\n", 15);
    return fd;
}

int connect(int fd, const struct sockaddr *address, socklen_t len)
{
    const struct sockaddr_in *target = (const void *)address;
    if (!target || len != sizeof(*target) || target->sin_family != AF_INET ||
            target->sin_port != htons(4028) || target->sin_addr.s_addr != htonl(INADDR_LOOPBACK)) {
        errno = EAFNOSUPPORT;
        return -1;
    }
    struct sockaddr_un local = {.sun_family = AF_UNIX, .sun_path = B8_FIXTURE_SOCKET};
    int result = syscall(SYS_connect, fd, &local, sizeof local);
    if (result == 0)
        (void)write(STDERR_FILENO, "B8 Unix connect\n", 16);
    return result;
}
