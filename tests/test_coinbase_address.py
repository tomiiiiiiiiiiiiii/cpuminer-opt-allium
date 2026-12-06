#!/usr/bin/env python3
"""Compile the production payout decoder in isolation and test exact scripts.

Run on Linux: python3 tests/test_coinbase_address.py
Requires a C compiler and Python 3 (no miner or node dependencies).
"""
import ctypes
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
ALPHABET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def sha256d(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def base58check(version, program):
    payload = bytes([version]) + program
    raw = payload + sha256d(payload)[:4]
    n = int.from_bytes(raw, "big")
    result = ""
    while n:
        n, digit = divmod(n, 58)
        result = BASE58[digit] + result
    return "1" * (len(raw) - len(raw.lstrip(b"\0"))) + result


def witness_address(hrp, version, program, constant=None):
    if constant is None:
        constant = 1 if version == 0 else 0x2BC830A3
    bits = "".join(f"{byte:08b}" for byte in program)
    bits += "0" * (-len(bits) % 5)
    data = [version] + [int(bits[i:i+5], 2) for i in range(0, len(bits), 5)]
    values = [ord(c) >> 5 for c in hrp] + [0]
    values += [ord(c) & 31 for c in hrp] + data + [0] * 6
    chk = 1
    generators = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i, g in enumerate(generators):
            if (top >> i) & 1:
                chk ^= g
    chk ^= constant
    data += [(chk >> (5 * (5-i))) & 31 for i in range(6)]
    return hrp + "1" + "".join(ALPHABET[d] for d in data)


def run():
    source = (ROOT / "util.c").read_text()
    # Use the actual decoder and Base58 routines, not a duplicate implementation.
    base58 = source[source.index("static const char b58digits[]"):
                    source.index("bool jobj_binary(")]
    witness = source[source.index("static uint32_t bech32_polymod_step("):
                     source.index("/* Subtract the ")]
    preamble = r"""
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
const int pk_buffer_size_max = 26;
int pk_buffer_size = 25;
int opt_debug = 0;
#define applog(...) ((void)0)
static void be32enc(uint32_t *p, uint32_t x) {
    unsigned char *b = (unsigned char *)p;
    b[0] = x >> 24; b[1] = x >> 16; b[2] = x >> 8; b[3] = x;
}
typedef void (*hash_callback)(unsigned char *, const unsigned char *, int);
static hash_callback hashfn;
void set_hash(hash_callback cb) { hashfn = cb; }
static void sha256d(unsigned char *out, const unsigned char *in, int len) {
    hashfn(out, in, len);
}
"""
    with tempfile.TemporaryDirectory() as tmp:
        cfile = Path(tmp) / "payout.c"
        sofile = Path(tmp) / "payout.so"
        cfile.write_text(preamble + base58 + witness)
        subprocess.run([os.environ.get("CC", "cc"), "-std=c99", "-O2",
                        "-shared", "-fPIC", "-o", str(sofile), str(cfile)], check=True)
        lib = ctypes.CDLL(str(sofile))
        callback_type = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int)

        @callback_type
        def hash_callback(out, data, size):
            ctypes.memmove(out, sha256d(ctypes.string_at(data, size)), 32)

        lib.set_hash.argtypes = [callback_type]
        lib.set_hash.restype = None
        lib.set_hash(hash_callback)
        decode = lib.address_to_script
        decode.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p]
        decode.restype = ctypes.c_size_t
        count = 0

        def check(address, expected, capacity=42):
            nonlocal count
            buf = (ctypes.c_ubyte * 50)(*([0xA5] * 50))
            n = decode(buf, capacity, address.encode("ascii"))
            assert n == len(expected), (address, n, len(expected))
            assert bytes(buf[:n]) == expected, address
            assert bytes(buf[n:]) == b"\xa5" * (50-n), (address, "buffer overwritten")
            count += 1

        p20, p32, p40 = bytes(range(20)), bytes(range(32)), bytes(range(40))
        legacy = base58check(38, p20)
        check(legacy, b"\x76\xa9\x14" + p20 + b"\x88\xac")
        check(legacy, b"", 24)
        check(base58check(111, p20), b"\x76\xa9\x14" + p20 + b"\x88\xac")
        check(base58check(5, p20), b"\xa9\x14" + p20 + b"\x87")
        check(base58check(5, p20), b"", 22)
        check(legacy[:-1] + ("1" if legacy[-1] != "1" else "2"), b"")
        for hrp in ("grlc", "tgrlc", "rgrlc"):
            check(witness_address(hrp, 0, p20), b"\x00\x14" + p20)
            check(witness_address(hrp, 0, p32), b"\x00\x20" + p32)
            pq = witness_address(hrp, 1, p32)
            check(pq, b"\x51\x20" + p32)
            check(pq.upper(), b"\x51\x20" + p32)
            check(pq, b"", 33)
            check(pq[0].upper() + pq[1:], b"")
            check(pq[:-1] + ("q" if pq[-1] != "q" else "p"), b"")
            check(witness_address(hrp, 1, p32, 1), b"")
            check(witness_address(hrp, 0, p20, 0x2BC830A3), b"")
            check(witness_address(hrp, 0, p20[:-1]), b"")
            check(witness_address(hrp, 16, p40), b"\x60\x28" + p40)
            check(witness_address(hrp, 17, p32), b"")
        print(f"PASS: {count} payout address and buffer cases")


if __name__ == "__main__":
    run()
