/* k1r3-scl-helper.c — W9-B3: dedicated SCL pull-up refresher (2nd vCPU).
 *
 * Law context (march53/54 root cause): gpio-mockup has NO passive
 * pull-up — when the daemon's GpioWire releases SCL (direction "in"),
 * the stored line value stays at the last driven level (0) until a
 * debugfs 1-write lands. The daemon's clock_high() polls for 20 ms
 * ("SCL stuck low", s21_psu.rs:469). The C slave refreshes the pull
 * every iteration on cpu3, but a >20 ms TCG/vCPU stall on cpu3 alone
 * now kills the walk. This helper is DIVERSITY: an independent process
 * pinned to cpu2 writing "1" to the SCL debugfs attr every ~200 µs —
 * a stall must now hit BOTH vCPUs inside the same 20 ms window.
 *
 * It touches ONLY SCL (GPIO476): SDA is state-machine-owned by the
 * slave (ACK/TX-bit asserts) and a racing "1" would corrupt data bits.
 * SCL writes are idempotent (always "1"; the mockup ignores them while
 * the master actively drives SCL low — exact open-drain semantics).
 *
 * Build: aarch64-linux-gnu-gcc -static -Os -DPSU_GUEST (shares the
 * guest I/O law with k1r3-psu-slave-c.c via the PSU_SCL_HELPER macro).
 * Disclosed twin seam; GPL-3.0 (DCENT_OS emu-twin).
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <fcntl.h>
#include <time.h>
#include <errno.h>
#include <dirent.h>
#include <sched.h>
#include <sys/stat.h>
#include <sys/types.h>

#define SCL_GPIO 476
#define DBG_BASE "/sys/kernel/debug/gpio-mockup"
#define LOGF "/run/dcentos/k1r3-scl-helper.log"

static double mono_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

/* same discovery law as the slave: rank among gpio-mockup chips sorted
 * by base; fallback gpiochip4 for the fixed cmdline table. */
static char *find_dbg_file(int gpio, char *out, size_t outsz) {
    int bases[16];
    int nchips = 0;
    DIR *d = opendir("/sys/class/gpio");
    if (!d) return NULL;
    struct dirent *de;
    while ((de = readdir(d)) != NULL && nchips < 16) {
        if (strncmp(de->d_name, "gpiochip", 8) != 0) continue;
        char np[160], bp[160];
        snprintf(np, sizeof(np), "/sys/class/gpio/%s/name", de->d_name);
        snprintf(bp, sizeof(bp), "/sys/class/gpio/%s/base", de->d_name);
        FILE *nf = fopen(np, "r");
        if (!nf) continue;
        char label[64] = "";
        (void)!fscanf(nf, "%63s", label);
        fclose(nf);
        if (strncmp(label, "gpio-mockup", 11) != 0) continue;
        FILE *bf = fopen(bp, "r");
        if (!bf) continue;
        int b = -1;
        if (fscanf(bf, "%d", &b) != 1) b = -1;
        fclose(bf);
        if (b >= 0) bases[nchips++] = b;
    }
    closedir(d);
    for (int i = 1; i < nchips; i++) {
        int v = bases[i], j = i - 1;
        while (j >= 0 && bases[j] > v) { bases[j + 1] = bases[j]; j--; }
        bases[j + 1] = v;
    }
    for (int i = 0; i < nchips; i++) {
        int nxt = (i + 1 < nchips) ? bases[i + 1] : (1 << 30);
        if (bases[i] <= gpio && gpio < nxt) {
            snprintf(out, outsz, "%s/gpiochip%d/%d", DBG_BASE, i,
                     gpio - bases[i]);
            struct stat st;
            if (stat(out, &st) == 0) return out;
        }
    }
    if (gpio == SCL_GPIO) {
        snprintf(out, outsz, "%s/gpiochip4/%d", DBG_BASE, 0);
        struct stat st;
        if (stat(out, &st) == 0) return out;
    }
    return NULL;
}

static void nap(double s) {
    struct timespec ts = {
        .tv_sec = (time_t)s,
        .tv_nsec = (long)((s - (double)(time_t)s) * 1e9),
    };
    nanosleep(&ts, NULL);
}

int main(void) {
    /* cpu2 (NOT the slave's cpu3, NOT pinned away from the daemon's
     * roam range — CFS, low duty: one 1-byte write per ~200 µs). */
    cpu_set_t cpus;
    CPU_ZERO(&cpus);
    CPU_SET(2, &cpus);
    (void)!sched_setaffinity(0, sizeof(cpus), &cpus);

    char path[128];
    if (!find_dbg_file(SCL_GPIO, path, sizeof(path))) {
        int fd = open(LOGF, O_WRONLY | O_APPEND | O_CREAT, 0644);
        if (fd >= 0) {
            dprintf(fd, "%8.3f FATAL: no gpio-mockup debugfs file for scl\n",
                    mono_now());
            close(fd);
        }
        return 1;
    }
    int wfd = open(path, O_WRONLY);   /* debugfs attr: write-only law */
    if (wfd < 0) return 1;
    int lfd = open(LOGF, O_WRONLY | O_APPEND | O_CREAT, 0644);
    if (lfd >= 0) {
        dprintf(lfd, "%8.3f scl helper start: %s (cpu2, 200us cadence)\n",
                mono_now(), path);
    }

    long writes = 0, errs = 0;
    double last_log = mono_now();
    for (;;) {
        char c = '1';
        ssize_t rc = write(wfd, &c, 1);
        if (rc == 1) writes++;
        else if (errs < 5) {
            errs++;
            if (lfd >= 0)
                dprintf(lfd, "%8.3f WARN write errno=%d (%s)\n",
                        mono_now(), errno, strerror(errno));
        }
        nap(0.0002);
        double now = mono_now();
        if (lfd >= 0 && now - last_log > 30.0) {
            dprintf(lfd, "%8.3f alive writes=%ldk errs=%ld\n",
                    mono_now(), writes / 1000, errs);
            last_log = now;
        }
    }
}
