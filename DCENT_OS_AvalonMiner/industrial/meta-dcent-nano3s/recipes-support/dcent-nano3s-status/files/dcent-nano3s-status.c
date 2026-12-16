// SPDX-License-Identifier: GPL-3.0-only
#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef MINER_PORT
#define MINER_PORT 4028
#endif
#define REPLY_CAP (1024 * 1024)

static int exchange(int fd, const char *request)
{
    size_t sent = 0;
    size_t request_len = strlen(request);
    while (sent < request_len) {
        ssize_t size = send(fd, request + sent, request_len - sent, MSG_NOSIGNAL);
        if (size < 0 && errno == EINTR)
            continue;
        if (size <= 0)
            return -1;
        sent += (size_t)size;
    }

    // The SDK sends a NUL terminator and closes after one response.
    static char reply[REPLY_CAP];
    size_t used = 0;
    while (used < sizeof reply) {
        ssize_t size = recv(fd, reply + used, sizeof reply - used, 0);
        if (size < 0 && errno == EINTR)
            continue;
        if (size < 0)
            return -1;
        if (size == 0)
            break;
        used += (size_t)size;
    }
    if (used < 3 || used == sizeof reply || reply[used - 1] != '\0' ||
        reply[0] != '{' || reply[used - 2] != '}' ||
        memchr(reply, '\0', used - 1) != NULL) {
        errno = EPROTO;
        return -1;
    }
    if (fwrite(reply, 1, used - 1, stdout) != used - 1 ||
        putchar('\n') == EOF || fflush(stdout) == EOF)
        return -1;
    return 0;
}

int main(int argc, char **argv)
{
    static const char *const reads[] = {"version", "summary", "estats", "pools"};
    const char *verb = argc == 2 ? argv[1] : "summary";
    size_t index = 0;
    while (index < sizeof reads / sizeof reads[0] && strcmp(verb, reads[index]))
        ++index;
    if (argc > 2 || index == sizeof reads / sizeof reads[0]) {
        fprintf(stderr, "Usage: dcent-nano3s-status [version|summary|estats|pools]\n");
        return 2;
    }

    char request[64];
    snprintf(request, sizeof request, "{\"command\":\"%s\"}", reads[index]);
    struct sockaddr_in address = {
        .sin_family = AF_INET,
        .sin_port = htons(MINER_PORT),
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
    };
    // Bound the entire exchange, including a peer that dribbles bytes.
    alarm(3);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0 || connect(fd, (struct sockaddr *)&address, sizeof address) < 0 ||
        exchange(fd, request) < 0) {
        perror("dcent-nano3s-status");
        if (fd >= 0)
            close(fd);
        return 1;
    }
    close(fd);
    return 0;
}
