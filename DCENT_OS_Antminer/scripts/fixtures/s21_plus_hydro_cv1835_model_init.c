// SPDX-License-Identifier: GPL-3.0-only
/* Finite, no-storage Cvitek management probe for ARM64 QEMU. */
#include <arpa/inet.h>
#include <net/if.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef TARGET
#define TARGET "cv1835-s21plus-hydro"
#endif
#ifndef BOOTARGS
#define BOOTARGS "rdinit=/init panic=-1 dcent.model=s21-plus-hydro-cv1835-20250219-idle-v1"
#endif
#ifndef MODEL_KERNEL_RELEASE
#define MODEL_KERNEL_RELEASE "4.9.38-tag-"
#endif
#define MOUNT_FLAGS (MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC)

static int read_exact(const char *path, const char *expected)
{
    char body[256];
    FILE *file = fopen(path, "rb");
    if (!file)
        return 0;
    size_t count = fread(body, 1, sizeof(body), file);
    int exact = !ferror(file) && count == strlen(expected) && memcmp(body, expected, count) == 0;
    fclose(file);
    return exact;
}

static int set_loopback_up(void)
{
    struct ifreq interface = {.ifr_name = "lo"};
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return 0;
    int ok = ioctl(fd, SIOCGIFFLAGS, &interface) == 0;
    interface.ifr_flags |= IFF_UP;
    ok = ok && ioctl(fd, SIOCSIFFLAGS, &interface) == 0;
    close(fd);
    return ok;
}

#ifdef MODEL_HARDWARE_WITNESS
static int http_status_ready(const char *request, const char *expected, int idle)
#else
static int auth_status_ready(void)
#endif
{
#ifndef MODEL_HARDWARE_WITNESS
    const char request[] = "GET /api/auth/status HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n"
                           "Connection: close\r\n\r\n";
#endif
    const struct sockaddr_in peer = {
        .sin_family = AF_INET, .sin_port = htons(8080), .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
    };
    const struct timeval timeout = {.tv_sec = 1};
#ifdef MODEL_HARDWARE_WITNESS
    char response[16384];
    size_t request_size = strlen(request);
#else
    char response[2048];
    size_t request_size = sizeof(request) - 1;
#endif
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return 0;
    int ok = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0 &&
             connect(fd, (const struct sockaddr *)&peer, sizeof(peer)) == 0 &&
             send(fd, request, request_size, MSG_NOSIGNAL) == (ssize_t)request_size;
    size_t used = 0;
    while (ok && used + 1 < sizeof(response)) {
        ssize_t count = read(fd, response + used, sizeof(response) - used - 1);
        if (count <= 0)
            break;
        used += (size_t)count;
    }
    close(fd);
    response[used] = '\0';
#ifdef MODEL_HARDWARE_WITNESS
    if (!ok || strncmp(response, "HTTP/1.1 200 ", 13) != 0 || !strstr(response, expected))
        return 0;
    if (!idle)
        return 1;
    const char nominal_zero[] = "\"nominal_hashrate_ths\":0.0";
    const char *zero = strstr(response, nominal_zero);
    return zero && (zero[sizeof(nominal_zero) - 1] == ',' || zero[sizeof(nominal_zero) - 1] == '}') &&
           strstr(response, "\"chains\":[]") != NULL;
#else
    return ok && strncmp(response, "HTTP/1.1 200 ", 13) == 0 &&
           strstr(response, "\"password_set\":false") != NULL;
#endif
}

#ifdef MODEL_HARDWARE_WITNESS
static int auth_status_ready(void)
{
    return http_status_ready("GET /api/auth/status HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nConnection: close\r\n\r\n",
                             "\"password_set\":false", 0);
}

static int idle_status_ready(void)
{
    return http_status_ready("GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nConnection: close\r\n\r\n",
                             "\"nominal_hashrate_source\":\"unavailable\"", 1);
}
#endif

static int management_probe(void)
{
    pid_t daemon = fork();
    if (daemon < 0)
        return 0;
    if (!daemon) {
        execl("/usr/bin/dcentrald", "dcentrald", "--config", "/etc/dcentrald-model.toml", (char *)NULL);
        _exit(127);
    }
    int ready = 0;
    for (int attempt = 0; attempt < 150 && !ready; ++attempt) {
        ready = auth_status_ready();
        if (!ready)
            usleep(100000);
    }
#ifdef MODEL_HARDWARE_WITNESS
    ready = ready && idle_status_ready();
#endif
    int status;
    kill(daemon, SIGTERM);
    for (int attempt = 0; attempt < 100; ++attempt) {
        if (waitpid(daemon, &status, WNOHANG) == daemon)
            return ready && WIFEXITED(status) && WEXITSTATUS(status) == 0;
        usleep(100000);
    }
    kill(daemon, SIGKILL);
    return 0;
}

int main(void)
{
    struct utsname kernel;
    int context = getpid() == 1 && uname(&kernel) == 0 && strcmp(kernel.release, MODEL_KERNEL_RELEASE) == 0 &&
                  read_exact("/etc/dcentos/board_target", TARGET "\n") &&
                  mount("proc", "/proc", "proc", MOUNT_FLAGS, NULL) == 0 &&
                  read_exact("/proc/cmdline", BOOTARGS "\n") &&
                  mount("sysfs", "/sys", "sysfs", MOUNT_FLAGS, NULL) == 0 &&
                  set_loopback_up();
#ifdef MODEL_HARDWARE_WITNESS
    context = context && read_exact("/etc/dcentos/model_hardware_witness", MODEL_HARDWARE_WITNESS "\n");
#endif
    /* The stock kernel has no PL011 console on QEMU virt. Guest-origin QMP
       shutdown is the success observation. A failed check requests reset. */
    reboot(context && management_probe() ? RB_POWER_OFF : RB_AUTOBOOT);
    for (;;)
        pause();
}
