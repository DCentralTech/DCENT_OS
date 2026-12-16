"""Independent Bitcoin header and Stratum V1 replay reference (stdlib only)."""
import argparse
import binascii
from fractions import Fraction
import hashlib
import json
from pathlib import Path
import re
import struct


def target(difficulty, convention):
    divisor = Fraction(str(difficulty))
    numerator = {"bdiff": 0xffff << 208, "pdiff": (1 << 224) - 1}[convention]
    if divisor <= 0:
        raise ValueError("nonpositive difficulty")
    result = numerator // divisor
    if not 0 < result < (1 << 256) - 1:
        raise ValueError("unusable share target")
    return result


def sha256d(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def octets(value, width=None):
    if not isinstance(value, str) or not re.fullmatch(r"(?:[\da-fA-F]{2})*", value, re.ASCII):
        raise ValueError("bad hex field")
    data = bytes.fromhex(value)
    if width is not None and len(data) != width:
        raise ValueError("wrong field width")
    return data


def first_midstate(block):
    """FIPS 180-4 SHA-256 compression of exactly one unpadded header block."""
    state = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
             0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]
    constants = (
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2)
    mask = 0xffffffff

    def rotate(x, n):
        return ((x >> n) | (x << (32 - n))) & mask

    words = list(struct.unpack(">16I", block))
    for i in range(16, 64):
        x, y = words[i - 15], words[i - 2]
        s0 = rotate(x, 7) ^ rotate(x, 18) ^ (x >> 3)
        s1 = rotate(y, 17) ^ rotate(y, 19) ^ (y >> 10)
        words.append((words[i - 16] + s0 + words[i - 7] + s1) & mask)
    a, b, c, d, e, f, g, h = state
    for w, k in zip(words, constants):
        t1 = h + (rotate(e, 6) ^ rotate(e, 11) ^ rotate(e, 25)) + ((e & f) ^ (~e & g)) + k + w
        t2 = (rotate(a, 2) ^ rotate(a, 13) ^ rotate(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))
        a, b, c, d, e, f, g, h = (t1 + t2) & mask, a, b, c, (d + t1) & mask, e, f, g
    return struct.pack(">8I", *((x + y) & mask for x, y in zip(state, (a, b, c, d, e, f, g, h))))


def reconstruct(notify, en1, width, mask, fields):
    """Replay mining.notify and mining.submit (the worker label is omitted)."""
    job, prev, prefix, suffix, branches, version, nbits, _, _ = notify
    if len(fields) not in (4, 5) or fields[0] != job:
        raise ValueError("submit/job mismatch")
    coinbase = octets(prefix) + octets(en1) + octets(fields[1], width) + octets(suffix)
    root = sha256d(coinbase)
    for branch in branches:
        root = sha256d(root + octets(branch, 32))
    rolled = int.from_bytes(octets(version, 4), "big")
    if len(fields) == 5:
        bits = int.from_bytes(octets(fields[4], 4), "big")
        if mask == 0 or bits & ~mask:
            raise ValueError("unnegotiated version bits")
        rolled = (rolled & ~mask) | bits
    prev_words = struct.unpack(">8I", octets(prev, 32))
    header = (struct.pack("<9I", rolled, *prev_words) + root
              + octets(fields[2], 4)[::-1] + octets(nbits, 4)[::-1] + octets(fields[3], 4)[::-1])
    return {"coinbase": coinbase.hex(), "merkle": root.hex(), "header_hex": header.hex(),
            "share_hash": sha256d(header).hex()}


def meets(digest, limit):
    return int.from_bytes(digest, "little") <= limit


def check():
    vectors = json.loads(Path(__file__).with_name("fixtures").joinpath("mining_kat_vectors.json").read_text())
    header = octets(vectors["header"], 80)
    if sha256d(header)[::-1].hex() != vectors["display_hash"]:
        raise ValueError("published header hash")
    for pair in vectors["bm1362_factory"]["pairs"]:
        tx, rx = octets(pair["tx"], 88), octets(pair["rx"], 11)
        if (tx[:4] != bytes.fromhex("55aa2136") or rx[:2] != bytes.fromhex("aa55") or not rx[-1] & 0x80
                or pair["tx_sample"] >= pair["rx_sample"] or tx[4] != rx[7] & 0xf8
                or binascii.crc_hqx(tx[2:-2], 0xffff) != int.from_bytes(tx[-2:], "big")):
            raise ValueError("factory capture framing or job echo")
        def words_at(start):
            return b"".join(tx[i:i+4] for i in range(start + 28, start - 1, -4))
        version = (int.from_bytes(tx[82:86], "little") & ~0x1fffe000) | (int.from_bytes(rx[8:10], "big") << 13)
        header = (struct.pack("<I", version) + words_at(50) + words_at(18)
                  + tx[14:18] + tx[10:14] + rx[2:6])
        digest = sha256d(header)
        if digest[::-1].hex() != pair["display_hash"] or not meets(digest, target(1, "bdiff")):
            raise ValueError("factory TX/RX do not hash together")
    for name in ("esp13", "block_881423"):
        row = vectors[name]
        got = reconstruct(row["notify"], row["extranonce1"], 4, 0x1fffe000, row["submit"])
        digest = bytes.fromhex(got["share_hash"])
        if first_midstate(bytes.fromhex(got["header_hex"])[:64]).hex() != row["midstate"]:
            raise ValueError("retained midstate mismatch " + name)
        if (got["merkle"], got["header_hex"], digest[::-1].hex()) != (
                row["merkle"], row["header"], row["display_hash"]):
            raise ValueError("retained vector mismatch " + name)
        if name == "esp13":
            if meets(digest, target(row["difficulty"], "bdiff")) or not meets(digest, target(row["difficulty"], "pdiff")):
                raise ValueError("ESP share outside the pdiff/bdiff band")
        elif int(row["raw_version_bits"], 16) << 13 != int(row["submit"][4], 16):
            raise ValueError("block 881423 raw version bits")
    for row in vectors["widths"]:
        fields = ["kat", row["en2"], vectors["notify"][7], vectors["nonce"], vectors["bits"]]
        got = reconstruct(vectors["notify"], vectors["extranonce1"], len(row["en2"]) // 2, 0x1fffe000, fields)
        if (got["coinbase"], got["merkle"], got["header_hex"], bytes.fromhex(got["share_hash"])[::-1].hex()) != (
                row["coinbase"], row["merkle"], row["header"], row["display_hash"]):
            raise ValueError("extranonce2 vector " + row["en2"])
    for diff, modes in vectors["targets"].items():
        for mode, expected in modes.items():
            t = target(diff, mode)
            if (t != int(expected, 16) or not meets(t.to_bytes(32, "little"), t)
                    or meets((t + 1).to_bytes(32, "little"), t)):
                raise ValueError(f"target boundary {mode} {diff}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", required=True)
    parser.parse_args()
    check()
    print("Mining reference vectors passed")
