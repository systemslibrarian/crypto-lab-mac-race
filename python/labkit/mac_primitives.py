"""MAC Race primitives on top of labkit.primitives (shared with Hidden Bit).

CBC, CMAC and HMAC come from the `cryptography` package. SHA-256 is Python's
hashlib, except for one public tool that hashlib cannot do: resuming SHA-256
from a digest (length extension), which needs the compression function. That
function is written out here from FIPS 180-4 and checked in the tests against
hashlib itself and against the browser lab's own outputs.
"""

import struct

from cryptography.hazmat.primitives import cmac as _cmac
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .primitives import N, xor_bytes


def cbc_encrypt(key, iv, message):
    """CBC without padding: C1..Cm for whole-block M."""
    enc = Cipher(algorithms.AES(bytes(key)), modes.CBC(bytes(iv))).encryptor()
    return enc.update(bytes(message)) + enc.finalize()


def cbc_decrypt(key, iv, ciphertext):
    dec = Cipher(algorithms.AES(bytes(key)), modes.CBC(bytes(iv))).decryptor()
    return dec.update(bytes(ciphertext)) + dec.finalize()


def raw_cbc_mac(key, message):
    chain = bytes(N)
    cipher = Cipher(algorithms.AES(bytes(key)), modes.ECB()).encryptor()
    for i in range(0, len(message), N):
        chain = cipher.update(xor_bytes(chain, message[i:i + N]))
    return chain


def cmac(key, message):
    c = _cmac.CMAC(algorithms.AES(bytes(key)))
    c.update(bytes(message))
    return c.finalize()


def count_block(count):
    return count.to_bytes(N, "big")


def add_counter(x0, i):
    """X0 + i mod 2^128, big-endian."""
    return ((int.from_bytes(x0, "big") + i) % (1 << 128)).to_bytes(N, "big")


# --- SHA-256 compression (FIPS 180-4 section 6.2.2) for length extension -------

_K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]
_H0 = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]
_M32 = 0xFFFFFFFF


def _rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & _M32


def _compress(state, block):
    w = list(struct.unpack(">16I", block))
    for t in range(16, 64):
        s0 = _rotr(w[t - 15], 7) ^ _rotr(w[t - 15], 18) ^ (w[t - 15] >> 3)
        s1 = _rotr(w[t - 2], 17) ^ _rotr(w[t - 2], 19) ^ (w[t - 2] >> 10)
        w.append((w[t - 16] + s0 + w[t - 7] + s1) & _M32)
    a, b, c, d, e, f, g, h = state
    for t in range(64):
        t1 = (h + (_rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)) + ((e & f) ^ (~e & g)) + _K[t] + w[t]) & _M32
        t2 = ((_rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) & _M32
        a, b, c, d, e, f, g, h = (t1 + t2) & _M32, a, b, c, (d + t1) & _M32, e, f, g
    return [(x + y) & _M32 for x, y in zip(state, (a, b, c, d, e, f, g, h))]


def sha256_pad(total_bytes):
    """SHA-256 padding for an input of total_bytes bytes."""
    zeros = (55 - total_bytes) % 64
    return b"\x80" + bytes(zeros) + (total_bytes * 8).to_bytes(8, "big")


def sha256_resume(digest, processed_bytes, suffix):
    """Continue SHA-256 from a digest after processed_bytes bytes (a whole number of blocks)."""
    state = list(struct.unpack(">8I", bytes(digest)))
    data = bytes(suffix) + sha256_pad(processed_bytes + len(suffix))
    for i in range(0, len(data), 64):
        state = _compress(state, data[i:i + 64])
    return struct.pack(">8I", *state)


def sha256_core(data):
    """SHA-256 from the compression function alone (tested against hashlib)."""
    data = bytes(data) + sha256_pad(len(data))
    state = _H0
    for i in range(0, len(data), 64):
        state = _compress(state, data[i:i + 64])
    return struct.pack(">8I", *state)
