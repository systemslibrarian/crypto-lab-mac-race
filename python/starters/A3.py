# A3 · Dual Counter warm-up (checksum block)
# Adapted from V. T. Hoang, CIS 5371 lecture notes (FSU).
# Run: python run_game.py A3 starters/A3.py
def attack(oracle) -> dict[str, bytes]:
    # Integrity comes from the checksum block Σ = M1 ⊕ … ⊕ Mm.
    # You may call oracle.encrypt once.
    # Helpers in scope: xor, blocks, concat, equal, complement, fill.
    M = bytes(32)  # whole 16-byte blocks
    # C = oracle.encrypt(M)
    # parts = blocks(C)
    # TODO: build a ciphertext that the encryption oracle never returned but that decrypts.
    ciphertext = bytes(48)
    return {"ciphertext": ciphertext}
