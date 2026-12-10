# M6 · Secret-prefix MAC: T = SHA-256(K ‖ x)
# Adapted from V. T. Hoang, CIS 5371 lecture notes (FSU).
# Run: python run_game.py M6 solutions/M6.py
# M6 · LENGTH EXTENSION
#
# SHA-256’s output is its whole internal state after the padded input. From T = SHA-256(K ‖ x)
# and the public key length, anyone can continue hashing from T as if the input had been K ‖ x
# ‖ pad: the tag of x ‖ pad ‖ suffix is SHA-256 resumed from T over suffix. HMAC exists to
# prevent this.
#
# Stated value: Success probability 1.

async def attack(oracle):
    # length extension past the 16-byte key
    x = bytes.fromhex("01")
    T = await oracle.tag(x)
    glue = await oracle.pad(16 + len(x))
    suffix = b"&admin=1"
    tag = await oracle.resume(T, 16 + len(x) + len(glue), suffix)
    return {"message": x + glue + suffix, "tag": tag}
