/* k1r3-psu-slave-c.c — W9-B3 class-D escalation: the K1R3 PSU slave wire
 * loop rewritten in C (native syscall rate) after the F-5 vCPU-skew family
 * kept killing python-driven marches (W9-B2 §9-§11; W9-B3 march43/44).
 *
 * LAW SOURCE: this is a line-by-line port of overlay-src/k1r3-psu-slave.py
 * (the proven python slave — march24/27/32/37/44 full-admission receipts).
 * The state machine, frame layer, reply table, log lines, and main-loop
 * ORDER are replicated exactly; the ONLY intended delta is the iteration
 * rate (python ~2.5-3.2k iters/s ceiling -> C native syscall rate).
 *
 * Build modes (single source, one law):
 *   aarch64-linux-gnu-gcc -static -Os -DPSU_GUEST  -> guest wire slave
 *   gcc -O2 -DPSU_SIM_TEST                          -> host oracle test
 *     (a C port of scratch/k1r3_slave_sim_test.py: Mockup + GpioWire
 *     Master drive the SAME core; asserts the identical replies)
 *
 * Disclosed twin seam (unchanged from the python slave): there is no
 * physical PSU; this model answers the daemon's production admission wire
 * from the guest. The "rails" are the echo of the daemon's own request.
 * License: GPL-3.0 (DCENT_OS emu-twin).
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>
#include <unistd.h>
#include <fcntl.h>
#include <time.h>
#include <errno.h>
#include <dirent.h>
#include <sched.h>
#include <sys/stat.h>
#include <sys/types.h>

#if defined(PSU_SIM_TEST)
#include <assert.h>
#endif

/* ------------------------------------------------------------------ */
/* Shared constants                                                    */
/* ------------------------------------------------------------------ */
#define SCL_GPIO 476
#define SDA_GPIO 477
#define ADDR_W   0x20
#define ADDR_R   0x21
#define VERSION  0x76

/* I2C direction codes (python used strings; C uses ints, same law) */
#define M_IDLE 0
#define M_ADDR 1
#define M_RX   2
#define M_TX   3

#define RX_BYTES_MAX 64
#define FRAME_BUF_MAX 96
#define TX_QUEUE_MAX 128

static double mono_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

/* ------------------------------------------------------------------ */
/* Core slave state machine (exact port of PsuSlave)                   */
/* ------------------------------------------------------------------ */
typedef struct {
    /* frame layer */
    uint8_t tx_queue[TX_QUEUE_MAX];
    int     tx_queue_len;
    uint8_t frame_buf[FRAME_BUF_MAX];
    int     frame_buf_len;
    int     prev_scl, prev_sda;
    long    nreads, nwrites, nack_reads;
    /* per-transfer */
    int     mode;             /* M_IDLE/M_ADDR/M_RX/M_TX */
    int     bit_i, shift;
    uint8_t rx_bytes[RX_BYTES_MAX];
    int     rx_bytes_len;
    int     need_ack, ack_pending, sda_assert;
    uint8_t tx_byte;
    int     tx_bit_i;
    double  last_edge;
} PsuSlave;

/* logging: guest writes the same file the census greps; sim captures */
static char sim_log_buf[16384];
#if !defined(PSU_SIM_TEST)
static int  guest_log_fd = -1;
#endif

static void psu_log(const char *fmt, ...) {
    char line[512];
    va_list ap;
    int hdr = snprintf(line, sizeof(line), "%8.3f ", mono_now());
    if (hdr < 0 || hdr >= (int)sizeof(line) - 2) return;
    va_start(ap, fmt);
    int n = vsnprintf(line + hdr, sizeof(line) - (size_t)hdr - 2, fmt, ap);
    va_end(ap);
    if (n < 0) return;
    int total = hdr + n;
    line[total] = '\n';
    line[total + 1] = '\0';
    total++;
#if defined(PSU_SIM_TEST)
    if (strlen(sim_log_buf) + total + 1 < sizeof(sim_log_buf))
        strcat(sim_log_buf, line);
#else
    if (guest_log_fd >= 0) {
        ssize_t rc = write(guest_log_fd, line, (size_t)total);
        (void)rc;
    }
#endif
}

static const char *mode_str(int m) {
    switch (m) {
    case M_ADDR: return "addr";
    case M_RX:   return "rx";
    case M_TX:   return "tx";
    default:     return "None";
    }
}

static void hexs(const uint8_t *b, int n, char *out, size_t outsz) {
    size_t p = 0;
    for (int i = 0; i < n && p + 3 < outsz; i++)
        p += (size_t)snprintf(out + p, outsz - p, "%02x", b[i]);
    out[p] = 0;
}

/* frame = 55 AA <len=payload+4> <cmd> <payload> <u16le byte-sum> */
static int build_frame(uint8_t cmd, const uint8_t *payload, int plen,
                       uint8_t *out, int outsz) {
    int total = plen + 6;
    if (total > outsz) return 0;
    unsigned ck = (unsigned)(plen + 4) + (unsigned)cmd;
    for (int i = 0; i < plen; i++) ck += (unsigned)payload[i];
    out[0] = 0x55; out[1] = 0xAA;
    out[2] = (uint8_t)(plen + 4);
    out[3] = cmd;
    memcpy(out + 4, payload, (size_t)plen);
    out[total - 2] = (uint8_t)(ck & 0xFF);
    out[total - 1] = (uint8_t)((ck >> 8) & 0xFF);
    return total;
}

static void handle_frame(PsuSlave *s, uint8_t cmd,
                         const uint8_t *payload, int plen) {
    uint8_t reply[32];
    int rlen = 0;
    if (cmd == 0x02) {
        reply[0] = VERSION; reply[1] = 0x00; rlen = 2;
    } else if (cmd == 0x83 || cmd == 0x81) {
        for (int i = 0; i < plen && i < 30; i++) reply[i] = payload[i];
        rlen = plen > 30 ? 30 : plen;      /* echo: readback policy */
    } else if (cmd == 0x0a) {
        reply[0] = 0x00; reply[1] = 0x00; rlen = 2;
    } else if (cmd == 0x01) {
        reply[0] = 0x04; reply[1] = 0x00; rlen = 2;
    } else {
        for (int i = 0; i < plen && i < 30; i++) reply[i] = payload[i];
        rlen = plen > 30 ? 30 : plen;
    }
    s->tx_queue_len = build_frame(cmd, reply, rlen, s->tx_queue,
                                  TX_QUEUE_MAX);  /* replace: single outstanding */
    char ph[80], fh[80];
    hexs(payload, plen, ph, sizeof(ph));
    hexs(s->tx_queue, s->tx_queue_len, fh, sizeof(fh));
    psu_log("RX cmd=0x%02x payload=%s -> TX %d B %s [wr=%ld rd=%ld]",
            cmd, ph, s->tx_queue_len, fh, s->nwrites, s->nreads);
}

static void end_write_transaction(PsuSlave *s) {
    s->nwrites++;
    if (s->rx_bytes_len == 0) return;
    if (s->rx_bytes[0] != 0x11) {
        char bh[160];
        hexs(s->rx_bytes, s->rx_bytes_len, bh, sizeof(bh));
        psu_log("WARN reg=0x%02x != 0x11, bytes=%s", s->rx_bytes[0], bh);
    }
    for (int i = 1; i < s->rx_bytes_len; i++) {
        if (s->frame_buf_len < FRAME_BUF_MAX)
            s->frame_buf[s->frame_buf_len++] = s->rx_bytes[i];
    }
    uint8_t *fb = s->frame_buf;
    int n = s->frame_buf_len;
    if (n >= 4 && fb[0] == 0x55 && fb[1] == 0xAA) {
        int total = fb[2] + 2;
        if (4 <= fb[2] && fb[2] <= 32 && n >= total) {
            unsigned ck = fb[total - 2] | (fb[total - 1] << 8);
            unsigned sum = 0;
            for (int i = 2; i < total - 2; i++) sum += fb[i];
            if ((sum & 0xFFFF) == ck) {
                handle_frame(s, fb[3], fb + 4, total - 6);
                s->frame_buf_len = 0;
            } else {
                char dh[200];
                hexs(fb, n, dh, sizeof(dh));
                psu_log("WARN checksum mismatch, drop %s", dh);
                s->frame_buf_len = 0;
            }
        }
    } else if (n > 40 || (n >= 2 && fb[0] != 0x55)) {
        s->frame_buf_len = 0;
    }
}

static void reset_xfer(PsuSlave *s) {
    s->mode = M_IDLE;
    s->bit_i = 0;
    s->shift = 0;
    s->rx_bytes_len = 0;
    s->need_ack = 0;
    s->ack_pending = 0;
    s->sda_assert = 0;
    s->tx_byte = 0;
    s->tx_bit_i = 0;
    s->last_edge = mono_now();
}

static void slave_init(PsuSlave *s) {
    memset(s, 0, sizeof(*s));
    s->prev_scl = 1;
    s->prev_sda = 1;
    reset_xfer(s);
}

static void set_tx_bit(PsuSlave *s) {
    if (s->tx_bit_i < 8) {
        int bit = (s->tx_byte >> (7 - s->tx_bit_i)) & 1;
        s->tx_bit_i++;
        s->sda_assert = (bit == 0);   /* 1-bits: released (pull-up) */
    }
}

/* returns sda_assert (1 = drive SDA low) */
static int slave_step(PsuSlave *s, int scl, int sda) {
    double now = mono_now();
    int scl_rise = !s->prev_scl && scl;
    int scl_fall = s->prev_scl && !scl;
    int start = (s->prev_sda && !sda && scl) ||
                (s->mode == M_IDLE && scl && !sda);
    int stop = !s->prev_sda && sda && scl;
    if (scl_rise || scl_fall) s->last_edge = now;
    s->prev_scl = scl;
    s->prev_sda = sda;

    if (start) {               /* also the resync law (missed STOPs) */
        if (s->mode == M_RX) { /* missed STOP: salvage the frame byte */
            end_write_transaction(s);
        } else if (s->mode == M_TX) {
            s->nreads++;
        }
        reset_xfer(s);
        s->mode = M_ADDR;
        return s->sda_assert;
    }
    if (stop) {
        if (s->mode == M_RX) {
            end_write_transaction(s);
        } else if (s->mode == M_TX) {
            s->nreads++;
        }
        reset_xfer(s);
        return s->sda_assert;
    }

    if (scl_rise) {
        if (s->ack_pending) {
            /* the ACK clock: the master samples OUR low; not data */
        } else if ((s->mode == M_ADDR || s->mode == M_RX) && s->bit_i < 8) {
            s->shift = ((s->shift << 1) | sda) & 0xFF;
            s->bit_i++;
            if (s->bit_i == 8) {
                uint8_t b = (uint8_t)s->shift;
                s->bit_i = 0;
                if (s->mode == M_ADDR) {
                    if (b == ADDR_W) {
                        s->mode = M_RX;
                        s->need_ack = 1;
                    } else if (b == ADDR_R && s->tx_queue_len > 0) {
                        s->mode = M_TX;
                        s->tx_byte = s->tx_queue[0];
                        memmove(s->tx_queue, s->tx_queue + 1,
                                (size_t)s->tx_queue_len - 1);
                        s->tx_queue_len--;
                        s->tx_bit_i = 0;
                        s->need_ack = 1;
                    } else {   /* unqueued read or wrong address: NACK */
                        s->nack_reads++;
                        if (s->nack_reads <= 5 || s->nack_reads % 100 == 0)
                            psu_log("NACK read addr=0x%02x #%ld",
                                    b, s->nack_reads);
                    }
                } else {       /* rx data byte (reg 0x11 or frame byte) */
                    if (s->rx_bytes_len < RX_BYTES_MAX)
                        s->rx_bytes[s->rx_bytes_len++] = b;
                    s->need_ack = 1;
                }
            }
        }
        return s->sda_assert;
    }

    if (scl_fall) {
        if (s->ack_pending) {  /* FE after the ACK clock: release */
            s->ack_pending = 0;
            s->sda_assert = 0;
            if (s->mode == M_TX) set_tx_bit(s); /* MSB right after addr ACK */
        } else if (s->need_ack) { /* FE8: byte done, assert ACK now */
            s->need_ack = 0;
            s->ack_pending = 1;
            s->sda_assert = 1;
        } else if (s->mode == M_TX) {
            if (s->tx_bit_i < 8) {
                set_tx_bit(s);
            } else {           /* FE after LSB sampled: release for NACK/STOP */
                s->sda_assert = 0;
            }
        }
        return s->sda_assert;
    }

    if (s->mode != M_IDLE && now - s->last_edge > 2.0) {
        psu_log("WARN scl idle >2s mid-transaction; resync IDLE (mode=%s)",
                mode_str(s->mode));
        reset_xfer(s);
    }
    return s->sda_assert;
}

/* ================================================================== */
/* PSU_SIM_TEST: host oracle — C port of scratch/k1r3_slave_sim_test.py */
/* ================================================================== */
#if defined(PSU_SIM_TEST)

typedef struct { int val[2], out[2]; } Mockup;   /* [0]=SCL [1]=SDA */

static void mock_master_pin(Mockup *m, int pin, int high) {
    if (high) { m->out[pin] = 0; }              /* release: value retained */
    else      { m->out[pin] = 1; m->val[pin] = 0; }
}
static void mock_slave_write(Mockup *m, int pin, int v) {
    if (!m->out[pin]) m->val[pin] = v ? 1 : 0;  /* ignored while master drives */
}
static int  mock_read(Mockup *m, int pin) { return m->val[pin]; }

typedef struct { Mockup *b; PsuSlave *s; int density; } Harness;

static void h_iter_once(Harness *h) {
    mock_slave_write(h->b, 0, 1);                       /* SCL pull-up */
    mock_slave_write(h->b, 1, h->s->sda_assert ? 0 : 1);
    (void)slave_step(h->s, mock_read(h->b, 0), mock_read(h->b, 1));
    if (h->s->sda_assert) mock_slave_write(h->b, 1, 0);
}
static void h_spin(Harness *h) {
    for (int i = 0; i < h->density; i++) h_iter_once(h);
}

typedef struct { Harness *h; Mockup *b; } Master;

static void m_settle(Master *m) { h_spin(m->h); }
static void m_pin(Master *m, int pin, int high) {
    mock_master_pin(m->b, pin, high);
    m_settle(m);
}
static int m_sample(Master *m, int pin) {
    m_settle(m);
    return mock_read(m->b, pin);
}
static void m_start(Master *m) {
    m_pin(m, 1, 1); m_pin(m, 0, 1);
    assert(m_sample(m, 0) == 1);      /* SCL not stuck low */
    assert(m_sample(m, 1) == 1);      /* SDA not stuck low before START */
    m_pin(m, 1, 0); m_pin(m, 0, 0);
}
static void m_stop(Master *m) {
    m_pin(m, 1, 0); m_pin(m, 0, 1);
    assert(m_sample(m, 0) == 1);
    m_pin(m, 1, 1);
}
static void m_bit(Master *m, int high) {
    m_pin(m, 1, high); m_pin(m, 0, 1); m_pin(m, 0, 0);
}
static int m_read_bit(Master *m) {
    m_pin(m, 1, 1); m_pin(m, 0, 1);
    int v = m_sample(m, 1);
    m_pin(m, 0, 0);
    return v;
}
static int m_byte(Master *m, int b) {
    for (int shift = 7; shift >= 0; shift--) m_bit(m, (b >> shift) & 1);
    return m_read_bit(m);             /* 1 = NACK */
}
static int m_write_txn(Master *m, const uint8_t *bytes, int n) {
    m_start(m);
    int nack = m_byte(m, 0x20);
    for (int i = 0; i < n; i++) nack = nack || m_byte(m, bytes[i]);
    m_stop(m);
    return nack;
}
static int m_read_txn(Master *m) {    /* returns byte or -1 on NACK */
    m_start(m);
    if (m_byte(m, 0x21)) { m_stop(m); return -1; }
    int v = 0;
    for (int i = 0; i < 8; i++) v = (v << 1) | m_read_bit(m);
    m_bit(m, 1);                      /* master NACK of the last (only) byte */
    m_stop(m);
    return v;
}

static int m_command(Master *m, int cmd, const uint8_t *payload, int plen,
                     uint8_t *got, int gotsz) {
    uint8_t f[64];
    int flen = build_frame((uint8_t)cmd, payload, plen, f, sizeof(f));
    for (int i = 0; i < flen; i++) {
        uint8_t txn[2] = { 0x11, f[i] };
        assert(!m_write_txn(m, txn, 2));
    }
    int gotn = 0;
    for (int i = 0; i < 34 && gotn < gotsz; i++) {
        int b = m_read_txn(m);
        if (b < 0) break;
        got[gotn++] = (uint8_t)b;
        if (gotn >= 2 && got[gotn - 2] == 0x55 && got[gotn - 1] == 0xAA) {
            int ln = m_read_txn(m);
            if (ln < 0) break;
            got[gotn++] = (uint8_t)ln;
            for (int k = 0; k < ln - 1 && gotn < gotsz; k++) {
                int b2 = m_read_txn(m);
                if (b2 < 0) break;
                got[gotn++] = (uint8_t)b2;
            }
            break;
        }
    }
    return gotn;
}

static void parse_reply(int cmd, const uint8_t *f, int n,
                        uint8_t *payload, int *plen) {
    (void)n;
    assert(f[0] == 0x55 && f[1] == 0xAA);
    int ln = f[2];
    assert(ln + 2 == n);
    assert(f[3] == cmd);
    int end = n - 2;
    unsigned ck = f[end] | (f[end + 1] << 8);
    unsigned sum = 0;
    for (int i = 2; i < end; i++) sum += f[i];
    assert((sum & 0xFFFF) == ck);
    *plen = end - 4;
    memcpy(payload, f + 4, (size_t)*plen);
}

int main(void) {
    Mockup bus = { .val = {1, 1}, .out = {0, 0} };
    PsuSlave sl;
    slave_init(&sl);
    Harness h = { .b = &bus, .s = &sl, .density = 3 };
    Master m = { .h = &h, .b = &bus };
    uint8_t got[64], payload[32];
    int plen, n;

    /* drain read must NACK honestly */
    assert(m_read_txn(&m) < 0);
    assert(sl.nack_reads == 1);

    /* version 0x02 */
    n = m_command(&m, 0x02, NULL, 0, got, sizeof(got));
    parse_reply(0x02, got, n, payload, &plen);
    assert(plen == 2 && payload[0] == 0x76 && payload[1] == 0x00);
    printf("version reply OK: %02x%02x\n", payload[0], payload[1]);

    /* set-voltage 0x83 [130,0] — exact echo */
    uint8_t sv[2] = { 130, 0 };
    n = m_command(&m, 0x83, sv, 2, got, sizeof(got));
    parse_reply(0x83, got, n, payload, &plen);
    assert(plen == 2 && payload[0] == 130 && payload[1] == 0);
    printf("set-voltage echo OK\n");

    /* watchdog 0x81 [1,0] — echo */
    uint8_t wd[2] = { 1, 0 };
    n = m_command(&m, 0x81, wd, 2, got, sizeof(got));
    parse_reply(0x81, got, n, payload, &plen);
    assert(plen == 2 && payload[0] == 1 && payload[1] == 0);
    printf("watchdog echo OK\n");

    /* heartbeat 0x0a */
    n = m_command(&m, 0x0a, NULL, 0, got, sizeof(got));
    parse_reply(0x0a, got, n, payload, &plen);
    printf("heartbeat reply OK: %02x\n", payload[0]);

    /* heartbeat again + corrupted-checksum frame must be dropped silently */
    n = m_command(&m, 0x0a, NULL, 0, got, sizeof(got));
    parse_reply(0x0a, got, n, payload, &plen);
    uint8_t cf[64];
    int cfl = build_frame(0x0a, NULL, 0, cf, sizeof(cf));
    cf[cfl - 1] ^= 0xFF;
    for (int i = 0; i < cfl; i++) {
        uint8_t txn[2] = { 0x11, cf[i] };
        assert(!m_write_txn(&m, txn, 2));
    }
    assert(m_read_txn(&m) < 0);
    printf("corrupt-frame silence OK\n");

    /* post-corruption recovery */
    n = m_command(&m, 0x0a, NULL, 0, got, sizeof(got));
    parse_reply(0x0a, got, n, payload, &plen);
    printf("post-corruption recovery OK\n");

    /* W9-B3 addition: the W9-B2 march28 corrupt-FIRST-byte path (a txn whose
     * first byte != 0x11) must WARN-and-continue, not die (F-2 regression) */
    uint8_t bad[3] = { 0x55, 0xaa, 0x04 };
    assert(!m_write_txn(&m, bad, 3));
    n = m_command(&m, 0x0a, NULL, 0, got, sizeof(got));
    parse_reply(0x0a, got, n, payload, &plen);
    assert(strstr(sim_log_buf, "WARN reg=0x55 != 0x11") != NULL);
    printf("corrupt-first-byte WARN-and-continue OK\n");

    printf("ALL C SIM TESTS PASSED  (writes=%ld reads=%ld nacks=%ld)\n",
           sl.nwrites, sl.nreads, sl.nack_reads);
    return 0;
}

/* ================================================================== */
/* PSU_GUEST: the real wire slave (aarch64 static)                     */
/* ================================================================== */
#elif defined(PSU_GUEST)

#define DBG_BASE "/sys/kernel/debug/gpio-mockup"
#define LOGF     "/run/dcentos/k1r3-psu-slave.log"
#define EXPORT_MARKER "/sys/class/gpio/gpio%d"

/* find_dbg_file: gpio-mockup debugfs dirs are named by chip ENUMERATION
 * index; primary law index = rank among mockup chips sorted by base;
 * fallback: K1R2's verified fixed table (gpiochip4 for 476/477). */
static char *find_dbg_file(int gpio, char *out, size_t outsz) {
    int bases[16];
    int nchips = 0;
    DIR *d = opendir("/sys/class/gpio");
    if (!d) return NULL;
    struct dirent *de;
    while ((de = readdir(d)) != NULL && nchips < 16) {
        if (strncmp(de->d_name, "gpiochip", 8) != 0) continue;
        char np[128], bp[128];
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
    /* insertion sort (nchips tiny) */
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
    if (gpio == SCL_GPIO || gpio == SDA_GPIO) {
        snprintf(out, outsz, "%s/gpiochip4/%d", DBG_BASE, gpio - SCL_GPIO);
        struct stat st;
        if (stat(out, &st) == 0) return out;
    }
    return NULL;
}

typedef struct {
    int  fd;
    ino_t ino;
    char path[64];
} SysLine;

static int sysline_open(SysLine *l, int gpio) {
    snprintf(l->path, sizeof(l->path), "/sys/class/gpio/gpio%d/value", gpio);
    l->fd = open(l->path, O_RDONLY);
    if (l->fd < 0) return -1;
    struct stat st;
    if (fstat(l->fd, &st) != 0) { close(l->fd); l->fd = -1; return -1; }
    l->ino = st.st_ino;
    return 0;
}

static void sysline_close(SysLine *l) {
    if (l->fd >= 0) close(l->fd);
    l->fd = -1;
}

static int sysline_verify(SysLine *l) {
    struct stat st;
    if (stat(l->path, &st) != 0 || st.st_ino != l->ino) return -1;
    return 0;
}

/* kernfs attribute reads are ONE-SHOT per f_pos — pread at offset 0
 * re-shows the value every time (march22/23 law). */
static int sysline_read(SysLine *l) {
    char buf[4];
    ssize_t n = pread(l->fd, buf, 4, 0);
    if (n <= 0) return -1;
    return buf[0] == '1' ? 1 : 0;
}

typedef struct { int fd; } DbgLine;

static int dbgline_open(DbgLine *d, int gpio) {
    char path[128];
    if (!find_dbg_file(gpio, path, sizeof(path))) return -1;
    d->fd = open(path, O_WRONLY);   /* 0200 write-only; never read */
    return d->fd;
}

/* gpio-mockup debugfs write applies whenever the master is not driving;
 * the fop never advances f_pos. march47 lesson: this attr does NOT accept
 * pwrite (no-llseek — pwrite returned an error my first version silently
 * discarded, so the pull-up 1-writes never landed and the wire died
 * "SCL stuck low"); use plain write() exactly like the python os.write
 * and COUNT failures so it can never hide again. */
static long dbg_write_errs = 0;

static void dbgline_write(DbgLine *d, int val) {
    char c = val ? '1' : '0';
    ssize_t rc = write(d->fd, &c, 1);
    if (rc != 1 && dbg_write_errs < 5) {
        dbg_write_errs++;
        psu_log("WARN dbg write failed errno=%d (%s) #%ld", errno,
                strerror(errno), dbg_write_errs);
    }
}

static void nap(double s) {
    struct timespec ts = {
        .tv_sec = (time_t)s,
        .tv_nsec = (long)((s - (double)(time_t)s) * 1e9),
    };
    nanosleep(&ts, NULL);
}

static int marker_exists(void) {
    char p[64];
    snprintf(p, sizeof(p), EXPORT_MARKER, SCL_GPIO);
    struct stat st;
    return stat(p, &st) == 0;
}

int main(void) {
    /* priority law (W9-B2 march34/37): SCHED_FIFO 80 (if the caller's chrt
     * did not already apply it) + self-pin to guest CPU 3 so no daemon
     * thread can share the wire model's vCPU. */
    int pinned = 0;
    cpu_set_t cpus;
    CPU_ZERO(&cpus);
    CPU_SET(3, &cpus);
    if (sched_setaffinity(0, sizeof(cpus), &cpus) == 0) pinned = 1;
    struct sched_param sp = { .sched_priority = 80 };
    (void)!sched_setscheduler(0, SCHED_FIFO, &sp);

    guest_log_fd = open(LOGF, O_WRONLY | O_APPEND | O_CREAT, 0644);

    DbgLine scl_w, sda_w;
    if (dbgline_open(&scl_w, SCL_GPIO) < 0 || dbgline_open(&sda_w, SDA_GPIO) < 0) {
        psu_log("FATAL: no gpio-mockup debugfs file for scl/sda");
        return 1;
    }
    SysLine scl_r, sda_r;
    memset(&scl_r, 0, sizeof(scl_r));
    memset(&sda_r, 0, sizeof(sda_r));
    PsuSlave slave;
    slave_init(&slave);

    psu_log("psu slave start (C engine, W9-B3) scl=%d sda=%d version=0x%02x "
            "addr=0x10 (dbg-write-only + sysfs-read law%s)",
            SCL_GPIO, SDA_GPIO, VERSION, pinned ? " cpu3" : "");

    int wire_owned = 0;
    long iters = 0;
    long io_errs = 0;
    double last_alive = mono_now();

    for (;;) {
        if (!wire_owned) {
            /* deep idle until the daemon exports the wire (GpioWire::open) */
            if (marker_exists()) {
                if (sysline_open(&scl_r, SCL_GPIO) != 0 ||
                    sysline_open(&sda_r, SDA_GPIO) != 0) {
                    sysline_close(&scl_r);
                    sysline_close(&sda_r);
                    nap(0.02);       /* gpio477 not exported yet */
                    continue;
                }
                wire_owned = 1;
                iters = 0;
                psu_log("gpio%d export seen — full speed (iters reset)",
                        SCL_GPIO);
                dbgline_write(&scl_w, 1);
                dbgline_write(&sda_w, 1);
                slave.prev_scl = sysline_read(&scl_r);
                slave.prev_sda = sysline_read(&sda_r);
            } else {
                nap(0.02);
            }
            continue;
        }
        /* pull-up law (march34: every-iteration writes are REQUIRED — the
         * pull field updates only on writes): SCL always; SDA unless
         * asserting low. Then read+step, then re-assert. */
        dbgline_write(&scl_w, 1);
        dbgline_write(&sda_w, slave.sda_assert ? 0 : 1);
        int scl = sysline_read(&scl_r);
        int sda = (scl < 0) ? -1 : sysline_read(&sda_r);
        if (scl < 0 || sda < 0) goto io_err;
        int assert_low = slave_step(&slave, scl, sda);
        if (assert_low) dbgline_write(&sda_w, 0);
        iters++;
        if ((iters & 31) == 0) {
            if (sysline_verify(&scl_r) != 0 || sysline_verify(&sda_r) != 0)
                goto io_err;
        }
        double now = mono_now();
        /* W9-B3 idle-throttle (march50 lesson): a full-speed FIFO spin
         * starves CFS/kthreads sharing cpu3 (march50: census TIMEOUTs,
         * daemon output frozen). When the wire has been quiet >50 ms
         * (mode IDLE, no SCL edges), nap 300 us — python-equivalent
         * monitoring rate (START resync arm proven at 3 kHz) — and let
         * cpu3 breathe in the idle gaps between master queries (~80-90%
         * of the walk). During transactions (edges every ~1 ms) the
         * loop stays at full C rate. */
        if (slave.mode == M_IDLE && now - slave.last_edge > 0.05)
            nap(0.0003);
        if (now - last_alive > 30.0) {
            psu_log("alive iters=%ldk mode=%s", iters / 1000,
                    mode_str(slave.mode));
            last_alive = now;
        }
        continue;
io_err:
        io_errs++;
        if (io_errs <= 2 || io_errs % 200 == 0)
            psu_log("WARN io#%ld: errno=%d (%s)", io_errs, errno,
                    strerror(errno));
        sysline_close(&scl_r);
        sysline_close(&sda_r);
        wire_owned = 0;
        reset_xfer(&slave);
        nap(0.02);
    }
}

#else
#error "build with -DPSU_GUEST or -DPSU_SIM_TEST"
#endif
