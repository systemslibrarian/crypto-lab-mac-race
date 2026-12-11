# A6 · Dual Counter Mode, Variant 1: splicing
# Adapted from V. T. Hoang, CIS 5371 lecture notes (FSU).
# Run: python run_game.py A6 starters/A6.py
def attack(oracle) -> dict[str, bytes]:
    # Variant 1: the checksum block is whitened by the same x0 in every message.
    # You may call oracle.encrypt at most 2 times.
    # Helpers in scope: xor, blocks, concat, equal, complement, fill.
    M = bytes(32)  # whole 16-byte blocks
    # C = oracle.encrypt(M)
    # parts = blocks(C)
    # TODO: build a ciphertext that the encryption oracle never returned but that decrypts.
    ciphertext = bytes(48)
    return {"ciphertext": ciphertext}
