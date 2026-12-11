# A1 · CBC with a 0ⁿ redundancy block
# Adapted from V. T. Hoang, CIS 5371 lecture notes (FSU).
# Run: python run_game.py A1 starters/A1.py
def attack(oracle) -> dict[str, bytes]:
    # Decryption accepts when the last plaintext block is all zeros.
    # You may call oracle.encrypt once.
    # Helpers in scope: xor, blocks, concat, equal, complement, fill.
    M = bytes(32)  # whole 16-byte blocks
    # C = oracle.encrypt(M)
    # parts = blocks(C)
    # TODO: build a ciphertext that the encryption oracle never returned but that decrypts.
    ciphertext = bytes(48)
    return {"ciphertext": ciphertext}
