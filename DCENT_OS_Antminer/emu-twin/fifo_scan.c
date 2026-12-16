/*
 * fifo_scan.c — midstate nonce scan accelerator for the DCENT emu-twin FIFO
 * seam (J3, wave 8). MIT — same license as emu-twin; funding D-Central.
 *
 * Purpose: the BM1398 work frames carry TRUE SHA-256 midstates (the FIFO
 * ABI compresses version+prevhash+merkle[0:28]); Python's hashlib cannot
 * inject a midstate, so nonce_engine._scan's pure-Python compression is
 * ~5 orders below silicon and a difficulty-1.0 share cannot return in run
 * budget. This helper performs the same computation (identical byte
 * conventions — the r10a-proven BYTE-REVERSED digest vs big-endian target
 * gate) at C speed. The twin uses it ONLY as an accelerator: the pure-Python
 * path remains the reference and the fallback.
 *
 * Build (WSL):  cc -O2 -shared -fPIC -o fifo_scan.so fifo_scan.c
 * Use (chain_server):  ctypes.CDLL(".../fifo_scan.so").fifo_scan_window(
 *     midstate32, tail12, start_nonce, count, target_be32) -> int32 nonce
 *     (-1 = none in window).  target_be32 = the share target as a 32-byte
 *     big-endian bignum (little-endian digest comparison — daemon law).
 */
#include <stdint.h>
#include <string.h>

static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_compress(uint32_t state[8], const uint8_t block[64])
{
    uint32_t w[64], a, b, c, d, e, f, g, h;
    int i;
    for (i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[i * 4] << 24) | ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) | (uint32_t)block[i * 4 + 3];
    }
    for (i = 16; i < 64; i++) {
        uint32_t s0 = ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = state[0]; b = state[1]; c = state[2]; d = state[3];
    e = state[4]; f = state[5]; g = state[6]; h = state[7];
    for (i = 0; i < 64; i++) {
        uint32_t S1 = ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = h + S1 + ch + K[i] + w[i];
        uint32_t S0 = ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

/* Returns the nonce in [start, start+count) whose double-SHA256 header hash
 * meets the target, or -1. Digest gate: int.from_bytes(digest, "little")
 * <= target  (byte-reversed digest big-endian — daemon/Bitcoin law). */
int32_t fifo_scan_window(const uint8_t midstate[32], const uint8_t tail[12],
                         uint32_t start_nonce, uint32_t count,
                         const uint8_t target[32])
{
    uint32_t ms[8];
    uint8_t block[64], digest[32];
    uint32_t i;
    for (i = 0; i < 8; i++) {
        ms[i] = ((uint32_t)midstate[i * 4] << 24) |
                ((uint32_t)midstate[i * 4 + 1] << 16) |
                ((uint32_t)midstate[i * 4 + 2] << 8) |
                (uint32_t)midstate[i * 4 + 3];
    }
    for (i = 0; i < count; i++) {
        uint32_t nonce = start_nonce + i;
        uint32_t st[8], s, out[8];
        uint8_t b2[64], outer[64];
        memcpy(st, ms, sizeof(st));
        /* block2: tail(12) + nonce LE(4) + 0x80 + pad + len(640 bits) */
        memset(b2, 0, sizeof(b2));
        memcpy(b2, tail, 12);
        b2[12] = (uint8_t)nonce;
        b2[13] = (uint8_t)(nonce >> 8);
        b2[14] = (uint8_t)(nonce >> 16);
        b2[15] = (uint8_t)(nonce >> 24);
        b2[16] = 0x80;
        b2[62] = 0x02; /* 640 bits = 80 bytes << 3 */
        b2[63] = 0x80;
        sha256_compress(st, b2);
        for (s = 0; s < 8; s++) {
            digest[s * 4] = (uint8_t)(st[s] >> 24);
            digest[s * 4 + 1] = (uint8_t)(st[s] >> 16);
            digest[s * 4 + 2] = (uint8_t)(st[s] >> 8);
            digest[s * 4 + 3] = (uint8_t)st[s];
        }
        /* outer: sha256(digest) — one block, length 256 bits */
        memset(outer, 0, sizeof(outer));
        memcpy(outer, digest, 32);
        outer[32] = 0x80;
        outer[62] = 0x01; /* 256 bits */
        {
            static const uint32_t H0[8] = {
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
            };
            memcpy(out, H0, sizeof(out));
            sha256_compress(out, outer);
        }
        /* gate: OUTER digest, little-endian interpretation (== reversed
         * digest read big-endian) <= big-endian target bignum (daemon law,
         * the r10a share-gate convention). */
        {
            uint8_t od[32];
            int32_t cmp = 0;
            for (s = 0; s < 8; s++) {
                od[s * 4] = (uint8_t)(out[s] >> 24);
                od[s * 4 + 1] = (uint8_t)(out[s] >> 16);
                od[s * 4 + 2] = (uint8_t)(out[s] >> 8);
                od[s * 4 + 3] = (uint8_t)out[s];
            }
            for (s = 0; s < 32 && cmp == 0; s++) {
                uint8_t dv = od[31 - s]; /* reversed -> big-endian read */
                if (dv < target[s]) { cmp = -1; }
                else if (dv > target[s]) { cmp = 1; }
            }
            if (cmp <= 0) {
                return (int32_t)nonce;
            }
        }
    }
    return -1;
}
