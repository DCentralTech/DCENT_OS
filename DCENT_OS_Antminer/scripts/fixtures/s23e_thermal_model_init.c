// SPDX-License-Identifier: GPL-3.0-only
/* PID 1 for the isolated S23e development model with a disposable SD fixture. */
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
#include <sys/time.h>
#include <sys/utsname.h>
#include <sys/wait.h>

#ifndef THERMAL_TEST_DAEMON_SHA256
#error "The model init requires an exact daemon digest."
#endif

#define DAEMON "/usr/bin/dcentrald"
#define CONFIG "/etc/dcentrald-model.toml"
#define MODEL_DRIVER "/sys/devices/platform/f8007100.ps7-xadc"
#define MODEL_RAW MODEL_DRIVER "/iio:device7/in_temp0_raw"
#define MODEL_OF MODEL_DRIVER "/of_node"
#define VOLATILE_DRIVER "/run/s23e-xadc"
#define XADC_NODE "/sys/firmware/devicetree/base/amba@0/ps7-xadc@f8007100"
#define MODEL_ARGS "mem=240M console=ttyPS0,115200 root=/dev/ram0 rootfstype=ext2 " \
                  "ramdisk_size=32768 ro init=/bin/management-init dcent.model=s23e-thermal-v1\n"
#define THERMAL_URL "/api/thermal/posture"
#define FIXTURE_PASSWORD_JSON "{\"password\":\"s23e-local-model-owner-only\"}"
#define INCORRECT_PASSWORD_JSON "{\"password\":\"s23e-local-model-refusal-only\"}"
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
    return valid && strcmp(hex, THERMAL_TEST_DAEMON_SHA256) == 0;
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

static int copy_fixture_value(const char *name)
{
    char source[256], target[256], value[128];
    snprintf(source, sizeof(source), MODEL_DRIVER "/iio:device7/%s", name);
    snprintf(target, sizeof(target), VOLATILE_DRIVER "/iio:device7/%s", name);
    int fd = open(source, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return 0;
    ssize_t length = read(fd, value, sizeof(value));
    close(fd);
    if (length <= 0 || (size_t)length >= sizeof(value))
        return 0;
    /* Start each boot at the qualified sample even for older used fixtures. */
    if (strcmp(name, "in_temp0_raw") == 0) {
        memcpy(value, "2750\n", 5);
        length = 5;
    }
    fd = open(target, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
        return 0;
    int copied = transfer_request(fd, value, (size_t)length);
    return close(fd) == 0 && copied;
}

static int prepare_volatile_driver(void)
{
    static const char *const attributes[] = {
        "name", "in_temp0_raw", "in_temp0_offset", "in_temp0_scale",
        "in_voltage0_vccint_raw", "in_voltage0_vccint_scale",
        "in_voltage1_vccaux_raw", "in_voltage1_vccaux_scale",
    };
    if (!EXACT_TEXT(XADC_NODE "/compatible", "xlnx,zynq-xadc-1.00.a\0") ||
        mkdir(VOLATILE_DRIVER, 0700) != 0 || mkdir(VOLATILE_DRIVER "/iio:device7", 0700) != 0)
        return 0;
    for (size_t i = 0; i < sizeof(attributes) / sizeof(attributes[0]); ++i) {
        if (!copy_fixture_value(attributes[i]))
            return 0;
    }
    return symlink(XADC_NODE, VOLATILE_DRIVER "/of_node") == 0 &&
           symlink(XADC_NODE, VOLATILE_DRIVER "/iio:device7/of_node") == 0;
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
        printf("DCENT_S23E_OWNER phase=retained-refusal status=%d\n", refused);
        if (refused != 401)
            return 0;
    }
    int status = http("POST", route, FIXTURE_PASSWORD_JSON, NULL);
    printf("DCENT_S23E_OWNER phase=%s status=%d\n", configured ? "retained-login" : "first-setup", status);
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

static int posture(const char *tag, const char *token, const char *expect)
{
    for (unsigned i = 0; i < 55; ++i) {
        const char *key = "\"control_board\":";
        const char *board = http("GET", THERMAL_URL, NULL, token) == 200 ? strstr(body(), key) : NULL;
        if (board && strncmp(board + strlen(key), "{", 1) == 0) {
            const char *end = strchr(board, '}');
            const char *found = strstr(board, expect);
            if (end && found && found < end) {
                int width = (int)(end - (board + strlen(key)) + 1);
                printf("DCENT_S23E_THERMAL %s %.*s\n", tag, width, board + strlen(key));
                return 1;
            }
        }
        usleep(100000);
    }
    return 0;
}

static int model_sample(const char *text)
{
    int fd = open(MODEL_RAW, O_WRONLY | O_TRUNC | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return 0;
    int result = transfer_request(fd, text, strlen(text));
    return close(fd) == 0 && result;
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
    int ready = owner >= 0;
    *entropy = ready && model_entropy();
    char token[65];
    int ok = *entropy && owner_session(owner, token) &&
             http("GET", "/api/system/health", NULL, token) == 200 &&
             strstr(body(), "\"is_mining\":false") &&
             http("GET", THERMAL_URL, NULL, NULL) == 401 &&
             posture("fresh", token, "\"temp_c\":65.33") &&
             unlink(MODEL_OF) == 0 &&
             posture("missing", token, "\"temp_c\":null") &&
             symlink(XADC_NODE, MODEL_OF) == 0 && model_sample("2219\n") &&
             posture("zero", token, "\"temp_c\":0.0") &&
             model_sample("NaN\n") &&
             posture("invalid", token, "\"temp_c\":null") &&
             http("POST", "/api/fan", "{\"target_pwm\":10}", token) == 409;
    sleep(2);
    int stopped = kill(daemon, SIGTERM) == 0 && wait_child(daemon, 120) == 0;
    printf("DCENT_S23E_THERMAL_DAEMON ready=%d checks=%d clean_stop=%d\n", ready, ok, stopped);
    return ok && stopped;
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    signal(SIGPIPE, SIG_IGN);
    struct utsname kernel;
    struct statfs root;
    int exact = getpid() == 1 && geteuid() == 0 && uname(&kernel) == 0 &&
                strcmp(kernel.release, "4.6.0-xilinx-g03c746f7") == 0 &&
                statfs("/", &root) == 0 && root.f_type == EXT2_SUPER_MAGIC &&
                (root.f_flags & MS_RDONLY) &&
                EXACT_TEXT("/etc/dcentos/board_target", "am2-s23e-u2h\n") &&
                EXACT_TEXT("/etc/dcentos/platform", "zynq\n");
    int mounts = exact &&
                 mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) == 0 &&
                 EXACT_TEXT("/proc/cmdline", MODEL_ARGS) &&
                 mount("sysfs", "/sys", "sysfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) == 0 &&
                 EXACT_TEXT(XADC_NODE "/compatible", "xlnx,zynq-xadc-1.00.a\0") &&
                 mount("tmpfs", "/run", "tmpfs", MS_NOSUID | MS_NODEV, "size=8388608") == 0 &&
                 mount("tmpfs", "/tmp", "tmpfs", MS_NOSUID | MS_NODEV, "size=8388608,mode=1777") == 0;
    int data = mounts && mount("/dev/mmcblk0p2", "/data", "ext2",
                               MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) == 0;
    int model_sysfs = data && EXACT_TEXT("/data/model-tag", "s23e-u2h thermal model SD\n") &&
                      mount("/data/model-sysfs", "/sys", NULL, MS_BIND, NULL) == 0;
    int volatile_xadc = model_sysfs &&
                        mount(NULL, "/sys", NULL, MS_BIND | MS_REMOUNT | MS_RDONLY |
                              MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) == 0 &&
                        prepare_volatile_driver() &&
                        mount(VOLATILE_DRIVER, MODEL_DRIVER, NULL, MS_BIND, NULL) == 0;
    struct statfs parent_fs, sensor_fs;
    int fixture = volatile_xadc && statfs("/sys", &parent_fs) == 0 && (parent_fs.f_flags & MS_RDONLY) &&
                  statfs(MODEL_DRIVER, &sensor_fs) == 0 && sensor_fs.f_type == TMPFS_MAGIC;
    if (fixture)
        printf("DCENT_S23E_XADC volatile=1 persisted_view_readonly=1\n");
    int daemon_verified = fixture && verified_daemon();
    int entropy = 0;
    int success = daemon_verified && loopback_up() && runtime_checks(&entropy);
    printf("DCENT_S23E_THERMAL_BOUNDS exact=%d mounts=%d fixture=%d daemon_sha=%d crng_ready=%d\n",
           exact, mounts, fixture, daemon_verified, entropy);
    int xadc_unmounted = !volatile_xadc || umount(MODEL_DRIVER) == 0;
    int fixture_unmounted = !model_sysfs || umount("/sys") == 0;
    sync();
    int data_unmounted = data && umount("/data") == 0;
    printf("DCENT_S23E_THERMAL_COMPLETE passed=%d data_unmounted=%d\n",
           success && xadc_unmounted && fixture_unmounted && data_unmounted, data_unmounted);
    reboot(RB_AUTOBOOT);
    for (;;)
        pause();
}
