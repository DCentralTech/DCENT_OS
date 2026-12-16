// SPDX-License-Identifier: GPL-3.0-only
/* PID 1 for the isolated U3S21EXPH idle-management model. */
#define main seed_entropy_main
#include "../../br2_external_dcentos/packages/seed-entropy/src/seed-entropy.c"
#undef main

#include <arpa/inet.h>
#include <linux/magic.h>
#include <net/if.h>
#include <signal.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/statfs.h>
#include <sys/sysmacros.h>
#include <sys/time.h>
#include <sys/utsname.h>
#include <sys/wait.h>

#ifndef U3_MODEL_DAEMON_SHA256
#error "The U3 model init requires an exact daemon digest."
#endif

#define DAEMON "/usr/bin/dcentrald"
#define CONFIG "/etc/dcentrald-model.toml"
#define THERMAL_URL "/api/thermal/posture"
#ifndef MODEL_READ_ONLY_DATA_ADMISSION
#define MODEL_READ_ONLY_DATA_ADMISSION 0
#endif
#ifndef MODEL_ARGS
#define MODEL_ARGS "mem=240M console=ttyPS0,115200 root=/dev/ram0 rootfstype=ext2 " \
                   "ramdisk_size=32768 ro init=/bin/management-init dcent.model=u3s21exph-idle-v1\n"
#define MODEL_BOARD_TARGET "am2-u3s21exph\n"
#define MARKER "am2-u3s21exph signed idle management model SD\n"
#define MODEL_LOG_PREFIX "DCENT_U3"
#define FIXTURE_PASSWORD_JSON "{\"password\":\"u3-local-model-owner-only\"}"
#define INCORRECT_PASSWORD_JSON "{\"password\":\"u3-local-model-refusal-only\"}"
#endif
static char wire[32768];

static int exact_bytes(const char *path, const char *expected, size_t length)
{
    char buffer[512];
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return 0;
    ssize_t actual = read(fd, buffer, sizeof(buffer));
    close(fd);
    return actual >= 0 && (size_t)actual == length && memcmp(buffer, expected, length) == 0;
}

#define EXACT_TEXT(path, value) exact_bytes(path, value, sizeof(value) - 1)

static int verified_daemon(void)
{
    struct stat metadata;
    struct sha256_context ctx;
    unsigned char digest[SHA256_DIGEST_SIZE], block[16384];
    char hex[2 * SHA256_DIGEST_SIZE + 1];
    int fd = open(DAEMON, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return 0;
    int valid = fstat(fd, &metadata) == 0 && S_ISREG(metadata.st_mode) &&
                metadata.st_size > 0 && metadata.st_size <= 24 * 1024 * 1024;
    size_t remaining = valid ? (size_t)metadata.st_size : 0;
    sha256_init(&ctx);
    while (remaining) {
        size_t want = remaining < sizeof(block) ? remaining : sizeof(block);
        ssize_t got = read(fd, block, want);
        if (got <= 0) {
            valid = 0;
            break;
        }
        sha256_update(&ctx, block, (size_t)got);
        remaining -= (size_t)got;
    }
    close(fd);
    sha256_final(&ctx, digest);
    sha256_hex(digest, hex);
    return valid && strcmp(hex, U3_MODEL_DAEMON_SHA256) == 0;
}

static int loopback_up(void)
{
    struct ifreq request = {0};
    strcpy(request.ifr_name, "lo");
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return 0;
    int result = ioctl(fd, SIOCGIFFLAGS, &request) == 0;
    if (result) {
        request.ifr_flags |= IFF_UP;
        result = ioctl(fd, SIOCSIFFLAGS, &request) == 0;
    }
    close(fd);
    return result;
}

static int wait_child(pid_t child, unsigned tenths)
{
    for (unsigned i = 0; i < tenths; ++i) {
        int status;
        pid_t waited = waitpid(child, &status, WNOHANG);
        if (waited == child)
            return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
        if (waited < 0)
            return -1;
        usleep(100000);
    }
    kill(child, SIGKILL);
    waitpid(child, NULL, 0);
    return -1;
}

static int seed_call(int keys, int initialize)
{
    pid_t child = fork();
    if (child < 0)
        return -1;
    if (child == 0) {
        char descriptor[32];
        snprintf(descriptor, sizeof(descriptor), "%d", keys);
        char *credit[] = {"seed-entropy", "/data/keys/random-seed", NULL};
        char *prepare[] = {"seed-entropy", "--initialize-if-missing-at",
                           descriptor, "random-seed", NULL};
        _exit(seed_entropy_main(initialize ? 4 : 2, initialize ? prepare : credit));
    }
    return wait_child(child, 50);
}

static int model_entropy(void)
{
    int keys = open("/data/keys", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (keys < 0)
        return 0;
    int status = seed_call(keys, 0);
    for (unsigned i = 0; status == 1 && i < 170; ++i) {
        /* On Linux 4.6 a read can transfer credited entropy into the
         * legacy secondary pool. The model discards every returned byte.
         * Only the maintained helper's getrandom readiness permits setup. */
        unsigned char discard[64];
        int random = open_random_device(O_RDONLY);
        if (random < 0 || validate_random_fd(random) != 0) {
            if (random >= 0)
                close(random);
            break;
        }
        ssize_t transferred = read(random, discard, sizeof(discard));
        secure_zero(discard, sizeof(discard));
        close(random);
        if (transferred != sizeof(discard))
            break;
        sleep(1);
        status = seed_call(keys, 1);
    }
    close(keys);
    unsigned char probe;
    return status == 0 && getrandom_nonblocking_probe(&probe) == 1;
}

static int transfer_request(int fd, const char *request, size_t length)
{
    while (length) {
        ssize_t count = write(fd, request, length);
        if (count <= 0)
            return 0;
        request += count;
        length -= (size_t)count;
    }
    return 1;
}

static const char *body(void)
{
    const char *payload = strstr(wire, "\r\n\r\n");
    return payload ? payload + 4 : "";
}

static int http(const char *method, const char *url, const char *content, const char *token)
{
    char request[1024], auth[96] = {0};
    if (token)
        snprintf(auth, sizeof(auth), "Authorization: Bearer %s\r\n", token);
    int length = snprintf(request, sizeof(request),
                          "%s %s HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n"
                          "Origin: http://127.0.0.1:8080\r\nConnection: close\r\n"
                          "Content-Type: application/json\r\nContent-Length: %zu\r\n%s\r\n%s",
                          method, url, content ? strlen(content) : 0,
                          auth, content ? content : "");
    if (length <= 0 || (size_t)length >= sizeof(request))
        return 0;
    struct sockaddr_in peer = {.sin_family = AF_INET, .sin_port = htons(8080),
                               .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    struct timeval timeout = {.tv_sec = 15};
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return 0;
    int ok = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0 &&
             connect(fd, (struct sockaddr *)&peer, sizeof(peer)) == 0 &&
             transfer_request(fd, request, (size_t)length);
    size_t used = 0;
    while (ok && used < sizeof(wire) - 1) {
        ssize_t count = read(fd, wire + used, sizeof(wire) - used - 1);
        if (count == 0)
            break;
        if (count < 0) {
            ok = 0;
            break;
        }
        used += (size_t)count;
    }
    close(fd);
    wire[used] = '\0';
    int status = 0;
    return ok && used < sizeof(wire) - 1 && *body() &&
           sscanf(wire, "HTTP/1.1 %d", &status) == 1 ? status : 0;
}

static int owner_status(void)
{
    if (http("GET", "/api/auth/status", NULL, NULL) != 200)
        return -1;
    int configured = strstr(body(), "\"password_set\":true") != NULL;
    int unconfigured = strstr(body(), "\"password_set\":false") != NULL;
    return configured != unconfigured ? configured : -1;
}

static int owner_session(int configured, char token[65])
{
    const char *route = configured ? "/api/auth/session" : "/api/auth/setup";
    if (configured) {
        int refused = http("POST", route, INCORRECT_PASSWORD_JSON, NULL);
        printf(MODEL_LOG_PREFIX "_OWNER phase=retained-refusal status=%d\n", refused);
        if (refused != 401)
            return 0;
    }
    int status = http("POST", route, FIXTURE_PASSWORD_JSON, NULL);
    printf(MODEL_LOG_PREFIX "_OWNER phase=%s status=%d\n", configured ? "retained-login" : "first-setup", status);
    if (status != 200)
        return 0;
    const char *key = "\"session_token\":\"";
    const char *value = strstr(body(), key);
    if (!value)
        return 0;
    value += strlen(key);
    if (strspn(value, "0123456789abcdef") != 64 || value[64] != '"')
        return 0;
    memcpy(token, value, 64);
    token[64] = '\0';
    return 1;
}

/* This namespace exposes the entropy devices and the model DATA partition. */
static int model_devices(void)
{
    return mount("tmpfs", "/dev", "tmpfs", MS_NOSUID | MS_NOEXEC, "size=1048576,mode=0755") == 0 &&
           mknod("/dev/null", S_IFCHR | 0666, makedev(1, 3)) == 0 &&
           mknod("/dev/random", S_IFCHR | 0666, makedev(1, 8)) == 0 &&
           mknod("/dev/urandom", S_IFCHR | 0666, makedev(1, 9)) == 0 &&
           mknod("/dev/mmcblk0p2", S_IFBLK | 0600, makedev(179, 2)) == 0;
}

static int runtime_checks(int *entropy)
{
    pid_t daemon = fork();
    if (daemon < 0)
        return 0;
    if (daemon == 0) {
        execl(DAEMON, "dcentrald", "--config", CONFIG, (char *)NULL);
        _exit(127);
    }
    int owner = -1;
    for (unsigned i = 0; i < 150 && owner < 0; ++i) {
        owner = owner_status();
        if (owner < 0)
            usleep(100000);
    }
    *entropy = owner >= 0 && model_entropy();
    char token[65];
    int authenticated = *entropy && owner_session(owner, token);
    int idle = authenticated && http("GET", "/api/system/health", NULL, token) == 200 &&
               strstr(body(), "\"is_mining\":false");
    int no_chains = authenticated && http("GET", "/api/status", NULL, token) == 200 &&
                    strstr(body(), "\"chains\":[]");
    int nominal_ok = 1;
#ifdef MODEL_CHECK_NOMINAL_HASHRATE
    const char nominal_zero[] = "\"nominal_hashrate_ths\":0.0";
    const char *zero = no_chains ? strstr(body(), nominal_zero) : NULL;
    nominal_ok = no_chains && strstr(body(), "\"nominal_hashrate_source\":\"unavailable\"") &&
                 zero && (zero[sizeof(nominal_zero) - 1] == ',' || zero[sizeof(nominal_zero) - 1] == '}');
    printf(MODEL_LOG_PREFIX "_NOMINAL_UNAVAILABLE verified=%d\n", nominal_ok);
#endif
    int unauthenticated_thermal = authenticated ? http("GET", THERMAL_URL, NULL, NULL) : 0;
    int thermal = authenticated && http("GET", THERMAL_URL, NULL, token) == 200 &&
                  strstr(body(), "\"control_board\":null") && strstr(body(), "\"valid_chain_count\":0") &&
                  strstr(body(), "\"max_temp_c\":null") && strstr(body(), "\"read_only\":true") &&
                  strstr(body(), "\"hardware_writes\":false");
    int fan = authenticated ? http("POST", "/api/fan", "{\"target_pwm\":10}", token) : 0;
    secure_zero(token, sizeof(token));
    int stopped = kill(daemon, SIGTERM) == 0 && wait_child(daemon, 120) == 0;
    printf(MODEL_LOG_PREFIX "_IDLE_RUNTIME ready=%d auth=%d idle=%d chains_empty=%d thermal_unavailable=%d "
           "unauth_thermal_http=%d fan_http=%d clean_stop=%d\n",
           owner >= 0, authenticated, idle, no_chains, thermal, unauthenticated_thermal, fan, stopped);
    return idle && no_chains && nominal_ok && thermal && unauthenticated_thermal == 401 && fan == 409 && stopped;
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    signal(SIGPIPE, SIG_IGN);
    struct utsname kernel;
    struct statfs root;
    int exact = getpid() == 1 && geteuid() == 0 && uname(&kernel) == 0 &&
                strcmp(kernel.release, "4.6.0-xilinx-g03c746f7") == 0 &&
                statfs("/", &root) == 0 && root.f_type == EXT2_SUPER_MAGIC && (root.f_flags & MS_RDONLY) &&
                EXACT_TEXT("/etc/dcentos/board_target", MODEL_BOARD_TARGET) &&
#ifdef MODEL_HARDWARE_WITNESS
                EXACT_TEXT("/etc/dcentos/model_hardware_witness", MODEL_HARDWARE_WITNESS) &&
#endif
                EXACT_TEXT("/etc/dcentos/platform", "zynq\n");
    int mounts = exact &&
                 mount("proc", "/proc", "proc", MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) == 0 &&
                 EXACT_TEXT("/proc/cmdline", MODEL_ARGS) &&
                 mount("sysfs", "/sys", "sysfs", MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) == 0 &&
                 mount("tmpfs", "/run", "tmpfs", MS_NOSUID | MS_NODEV, "size=8388608") == 0 &&
                 mount("tmpfs", "/tmp", "tmpfs", MS_NOSUID | MS_NODEV, "size=8388608,mode=1777") == 0 &&
                 model_devices();
    const unsigned long data_flags = MS_NOSUID | MS_NODEV | MS_NOEXEC;
    /* Model DATA admission can check identity without changing foreign ext2 metadata. */
    int data = mounts && mount("/dev/mmcblk0p2", "/data", "ext2", data_flags |
                               (MODEL_READ_ONLY_DATA_ADMISSION ? MS_RDONLY : 0), NULL) == 0;
    int marker = data && EXACT_TEXT("/data/model-tag", MARKER);
    int daemon = marker && verified_daemon();
    int entropy = 0;
    int successful = daemon &&
                     (!MODEL_READ_ONLY_DATA_ADMISSION || mount(NULL, "/data", NULL, MS_REMOUNT | data_flags, NULL) == 0) &&
                     loopback_up() && runtime_checks(&entropy);
    printf(MODEL_LOG_PREFIX "_IDLE_BOUNDS exact=%d mounts=%d marker=%d daemon_sha=%d crng_ready=%d\n",
           exact, mounts, marker, daemon, entropy);
    sync();
    int unmounted = data && umount("/data") == 0;
    printf(MODEL_LOG_PREFIX "_IDLE_COMPLETE passed=%d data_unmounted=%d\n", successful && unmounted, unmounted);
    reboot(RB_AUTOBOOT);
    for (;;)
        pause();
}
