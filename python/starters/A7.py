# A7 · Dual Counter Mode, Variant 1: recover x0
# Adapted from V. T. Hoang, CIS 5371 lecture notes (FSU).
# Run: python run_game.py A7 starters/A7.py
def attack(oracle) -> dict[str, bytes]:
    # Variant 1. Free public tools: await oracle.mulT(x), await oracle.gfMul(a, b), await oracle.gfInv(a).
    # You may call oracle.encrypt at most 3 times.
    # Helpers in scope: xor, blocks, concat, equal, complement, fill.
    M = bytes(32)  # whole 16-byte blocks
    # C = oracle.encrypt(M)
    # parts = blocks(C)
    # TODO: build a ciphertext that the encryption oracle never returned but that decrypts.
    ciphertext = bytes(48)
    return {"ciphertext": ciphertext}
