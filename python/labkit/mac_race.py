"""The sixteen MAC Race games, mirroring the browser Challenge.

Adapted from V. T. Hoang, CIS 5371 lecture notes (FSU).

Each factory makes one fresh game with fresh keys. `variant` "weak" is the
construction on the card; "sound" swaps in a sound construction behind the
same oracle (CMAC, HMAC, Encrypt-then-MAC with independent keys over IV and
ciphertext, or Dual Counter Mode with a fresh x0 per message), which is how
the tests show a correct attack measures about zero once the flaw is removed.
"""

from .game import Game, GameError, Method, read_bytes, read_record
from .mac_primitives import add_counter, cbc_decrypt, cbc_encrypt, cmac, count_block, raw_cbc_mac, sha256_pad, sha256_resume
from .primitives import (
    N, aes_decrypt, aes_encrypt, dcm_fresh_decrypt, dcm_fresh_encrypt, dcm_header, dcm_v1_decrypt, dcm_v1_encrypt,
    dcm_v2_decrypt, dcm_v2_encrypt, gf_inv, gf_mul, hmac_sha256, mul_t, random_bytes, sha256, split_blocks, xor_bytes,
)

DCM_SPI = 0x00001001
WHOLE_BLOCKS = dict(multiple_of=N, minimum=N, maximum=8 * N)
SIX_BLOCKS = dict(multiple_of=N, minimum=N, maximum=6 * N)


def _pair(argument, name):
    if not isinstance(argument, list) or len(argument) != 2:
        raise GameError(f"oracle.{name} needs two values.")
    return argument


GF_TOOLS = {
    "mulT": Method(lambda a: mul_t(read_bytes(a, "oracle.mulT(x)", exact=N)), counted=False),
    "gfMul": Method(lambda a: gf_mul(*(read_bytes(x, "block", exact=N) for x in _pair(a, "gfMul"))), counted=False),
    "gfInv": Method(lambda a: gf_inv(read_bytes(a, "oracle.gfInv(a)", exact=N)), counted=False),
}


# --- the two game shapes --------------------------------------------------------

def forgery(budget, tag, tag_length, rule, extra=None):
    methods = {"tag": Method(lambda a: tag(read_bytes(a, "oracle.tag(message)", **rule)))}
    methods.update(extra or {})

    def parse(raw):
        record = read_record(raw, ["message", "tag"])
        return read_bytes(record["message"], "message", **rule), read_bytes(record["tag"], "tag", exact=tag_length)

    def judge(answer, log):
        message, submitted = answer
        fresh = not any(name == "tag" and bytes(read_bytes(arg, "q", **rule)) == message for name, arg, _out, _c in log)
        won = fresh and tag(message) == submitted
        title = "FRESH FORGERY ACCEPTED" if won else "REPLAY DOES NOT WIN" if not fresh else "FORGERY REJECTED"
        return {"won": won, "fresh": fresh, "title": title}

    return Game(methods, budget, judge, parse)


def ciphertext(budget, encrypt, accepts, rule, extra=None, public_limit=256):
    methods = {"encrypt": Method(lambda a: encrypt(read_bytes(a, "oracle.encrypt(M)", **rule)))}
    methods.update(extra or {})

    def parse(raw):
        return read_bytes(read_record(raw, ["ciphertext"])["ciphertext"], "ciphertext", minimum=N, maximum=12 * N)

    def judge(c, log):
        fresh = not any(name == "encrypt" and out == c for name, _arg, out, _c in log)
        try:
            accepted = fresh and accepts(c)
        except Exception:  # a malformed forgery is rejected, never an error in the judge
            accepted = False
        won = bool(fresh and accepted)
        title = "FORGED CIPHERTEXT ACCEPTED" if won else "REPLAYED CIPHERTEXT DOES NOT WIN" if not fresh else "DECRYPTION REJECTED"
        return {"won": won, "fresh": fresh, "title": title}

    return Game(methods, budget, judge, parse, public_limit=public_limit)


def encrypt_then_mac(rule, extra=None):
    """The sound control for A1-A5: CBC under K1, HMAC-SHA256 under K2 over IV || C."""
    k1, k2 = random_bytes(N), random_bytes(32)

    def encrypt(m):
        iv = random_bytes(N)
        body = iv + cbc_encrypt(k1, iv, m)
        return body + hmac_sha256(k2, body)

    def accepts(c):
        if len(c) < 2 * N + 32 or (len(c) - 32) % N:
            return False
        return hmac_sha256(k2, c[:-32]) == c[-32:]

    return ciphertext(1, encrypt, accepts, rule, extra)


# --- M1-M6 ---------------------------------------------------------------------

def raw(variant="weak"):
    key = random_bytes(32)
    tag = (lambda m: raw_cbc_mac(key, m)) if variant == "weak" else (lambda m: cmac(key, m))
    return forgery(8, tag, N, WHOLE_BLOCKS)


def cmac_control(_variant="weak"):
    key = random_bytes(32)
    return forgery(8, lambda m: cmac(key, m), N, WHOLE_BLOCKS)

def m1(variant="weak"):
    key = random_bytes(N)
    tag = (lambda m: xor_bytes(*[aes_encrypt(key, b) for b in split_blocks(m)]) if len(m) > N else aes_encrypt(key, m)) if variant == "weak" else (lambda m: cmac(key, m))
    return forgery(0, tag, N, WHOLE_BLOCKS)


def m2(variant="weak"):
    key = random_bytes(N)
    return forgery(1, (lambda m: raw_cbc_mac(key, m)) if variant == "weak" else (lambda m: cmac(key, m)), N, WHOLE_BLOCKS)


def m3(variant="weak"):
    key = random_bytes(N)
    return forgery(1, (lambda m: aes_encrypt(key, raw_cbc_mac(key, m))) if variant == "weak" else (lambda m: cmac(key, m)), N, WHOLE_BLOCKS)


def m4(variant="weak"):
    key = random_bytes(N)
    return forgery(3, (lambda m: raw_cbc_mac(key, m + count_block(len(m) // N))) if variant == "weak" else (lambda m: cmac(key, m)), N, WHOLE_BLOCKS)


def m5(variant="weak"):
    k1, k2 = random_bytes(N), random_bytes(N)

    def zero_pad(m):
        return m if len(m) % N == 0 else m + bytes(N - len(m) % N)

    tag = (lambda m: aes_encrypt(k2, raw_cbc_mac(k1, zero_pad(m)))) if variant == "weak" else (lambda m: cmac(k1, m))
    return forgery(1, tag, N, dict(minimum=1, maximum=128))


def m6(variant="weak"):
    key = random_bytes(16)

    def pad(argument):
        if not isinstance(argument, int) or isinstance(argument, bool) or not 0 <= argument <= 4096:
            raise GameError("oracle.pad(n) needs a whole number of bytes n from 0 to 4096.")
        return sha256_pad(argument)

    def resume(argument):
        digest, processed, suffix = _three(argument)
        if not isinstance(processed, int) or processed < 0 or processed % 64:
            raise GameError("oracle.resume: processedBytes must be a whole number of 64-byte SHA-256 blocks.")
        return sha256_resume(read_bytes(digest, "digest", exact=32), processed, read_bytes(suffix, "suffix", maximum=256))

    extra = {"pad": Method(pad, counted=False), "resume": Method(resume, counted=False)}
    tag = (lambda m: sha256(key + m)) if variant == "weak" else (lambda m: hmac_sha256(key, m))
    return forgery(1, tag, 32, dict(maximum=256), extra)


def _three(argument):
    if not isinstance(argument, list) or len(argument) != 3:
        raise GameError("oracle.resume needs three values: oracle.resume(digest, processedBytes, suffix).")
    return argument


# --- A1-A5 ---------------------------------------------------------------------

def _redundancy(redundancy, rule, extra=None):
    key = random_bytes(N)

    def encrypt(m):
        iv = random_bytes(N)
        return iv + cbc_encrypt(key, iv, m + redundancy(m))

    def accepts(c):
        if len(c) < 3 * N or len(c) % N:
            return False
        plain = cbc_decrypt(key, c[:N], c[N:])
        return plain[-N:] == redundancy(plain[:-N])

    return ciphertext(1, encrypt, accepts, rule, extra)


def _h(m):
    return sha256(m)[:N]


def a1(variant="weak"):
    return _redundancy(lambda _m: bytes(N), SIX_BLOCKS) if variant == "weak" else encrypt_then_mac(SIX_BLOCKS)


def a2(variant="weak"):
    tool = {"h": Method(lambda a: _h(read_bytes(a, "oracle.h(M)", maximum=96)), counted=False)}
    return _redundancy(_h, SIX_BLOCKS, tool) if variant == "weak" else encrypt_then_mac(SIX_BLOCKS, tool)


def a3(variant="weak"):
    if variant == "sound":
        return encrypt_then_mac(SIX_BLOCKS)
    key, whiten = random_bytes(N), random_bytes(N)

    def xs(x0, count):
        return [aes_encrypt(whiten, add_counter(x0, i + 1)) for i in range(count)]

    def encrypt(m):
        blocks_ = split_blocks(m)
        x0 = random_bytes(N)
        x = xs(x0, len(blocks_) + 1)
        sigma = xor_bytes(*blocks_) if len(blocks_) > 1 else blocks_[0]
        return x0 + b"".join(xor_bytes(aes_encrypt(key, xor_bytes(b, x[i])), x[i]) for i, b in enumerate(blocks_ + [sigma]))

    def accepts(c):
        if len(c) < 3 * N or len(c) % N:
            return False
        x0, *rest = split_blocks(c)
        x = xs(x0, len(rest))
        plain = [xor_bytes(aes_decrypt(key, xor_bytes(b, x[i])), x[i]) for i, b in enumerate(rest)]
        checksum = plain.pop()
        return checksum == (xor_bytes(*plain) if len(plain) > 1 else plain[0])

    return ciphertext(1, encrypt, accepts, SIX_BLOCKS)


def a4(variant="weak"):
    rule = dict(exact=3 * N)
    if variant == "sound":
        return encrypt_then_mac(rule)
    key = random_bytes(N)

    def encrypt(m):
        iv = random_bytes(N)
        body = iv + cbc_encrypt(key, iv, m)
        return body + raw_cbc_mac(key, body)

    def accepts(c):
        return len(c) == 5 * N and raw_cbc_mac(key, c[:4 * N]) == c[4 * N:]

    return ciphertext(1, encrypt, accepts, rule)


def a5(variant="weak"):
    if variant == "sound":
        return encrypt_then_mac(SIX_BLOCKS)
    k1, k2 = random_bytes(N), random_bytes(32)

    def encrypt(m):
        iv = random_bytes(N)
        body = cbc_encrypt(k1, iv, m)
        return iv + body + hmac_sha256(k2, body)

    def accepts(c):
        if len(c) < 2 * N + 32 or (len(c) - 32) % N:
            return False
        return hmac_sha256(k2, c[N:-32]) == c[-32:]

    return ciphertext(1, encrypt, accepts, SIX_BLOCKS)


# --- A6-A8: Dual Counter Mode ----------------------------------------------------

def _dcm_v1(budget, variant, extra=None):
    key, x0, origin = random_bytes(N), random_bytes(N), random_bytes(N)
    if variant == "weak":
        return ciphertext(budget, lambda m: dcm_v1_encrypt(key, x0, m),
                          lambda c: len(c) % N == 0 and len(c) >= 2 * N and dcm_v1_decrypt(key, x0, c) is not None, SIX_BLOCKS, extra, 64)
    return ciphertext(budget, lambda m: dcm_fresh_encrypt(key, origin, m),
                      lambda c: len(c) % N == 0 and len(c) >= 3 * N and dcm_fresh_decrypt(key, origin, c) is not None, SIX_BLOCKS, extra, 64)


def a6(variant="weak"):
    return _dcm_v1(2, variant)


def a7(variant="weak"):
    return _dcm_v1(3, variant, GF_TOOLS)


def a8(variant="weak"):
    key, x0, origin, sound_key, used = random_bytes(N), random_bytes(N), random_bytes(N), random_bytes(N), set()

    def read_seq(value):
        if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 0xFFFFFFFF:
            raise GameError("seq must be a whole number from 0 to 4294967295.")
        return value

    def encrypt(argument):
        seq, m = _pair(argument, "encrypt")
        seq = read_seq(seq)
        if seq in used:
            raise GameError(f"Rejected: sequence number {seq} was already used.")
        used.add(seq)
        m = read_bytes(m, "M", **SIX_BLOCKS)
        if variant == "weak":
            return dcm_v2_encrypt(key, x0, DCM_SPI, seq, m)
        return dcm_fresh_encrypt(sound_key, origin, m, dcm_header(seq, DCM_SPI))

    def accepts(seq, c):
        if len(c) % N:
            return False
        if variant == "weak":
            return len(c) >= 2 * N and dcm_v2_decrypt(key, x0, DCM_SPI, seq, c) is not None
        return len(c) >= 3 * N and dcm_fresh_decrypt(sound_key, origin, c, dcm_header(seq, DCM_SPI)) is not None

    def parse(raw):
        record = read_record(raw, ["seq", "ciphertext"])
        return read_seq(record["seq"]), read_bytes(record["ciphertext"], "ciphertext", minimum=N, maximum=12 * N)

    def judge(answer, log):
        seq, c = answer
        fresh = not any(name == "encrypt" and arg[0] == seq and out == c for name, arg, out, _c in log)
        won = bool(fresh and accepts(seq, c))
        title = "FORGED PACKET ACCEPTED" if won else "REPLAYED PACKET DOES NOT WIN" if not fresh else "DECRYPTION REJECTED"
        return {"won": won, "fresh": fresh, "title": title}

    methods = {"encrypt": Method(encrypt)}
    methods.update(GF_TOOLS)
    return Game(methods, 2, judge, parse, public_limit=64)


# ref -> (id, kind, factory)
EXERCISES = {
    "RAW": ("raw", "forgery", raw),
    "CMAC": ("cmac", "forgery", cmac_control),
    "M1": ("xor-mac", "forgery", m1),
    "M2": ("cbc-mac-variable", "forgery", m2),
    "M3": ("ecbc-same-key", "forgery", m3),
    "M4": ("cbc-mac-count-appended", "forgery", m4),
    "M5": ("ecbc-zero-padding", "forgery", m5),
    "M6": ("secret-prefix-sha256", "forgery", m6),
    "A1": ("cbc-zero-block", "ciphertext-forgery", a1),
    "A2": ("cbc-hash-redundancy", "ciphertext-forgery", a2),
    "A3": ("dual-counter-warmup", "ciphertext-forgery", a3),
    "A4": ("etm-same-key", "ciphertext-forgery", a4),
    "A5": ("etm-iv-unauthenticated", "ciphertext-forgery", a5),
    "A6": ("dcm-v1-splice", "ciphertext-forgery", a6),
    "A7": ("dcm-v1-recover-x0", "ciphertext-forgery", a7),
    "A8": ("dcm-v2-forge", "ciphertext-forgery", a8),
}
