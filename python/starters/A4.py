# A4 · Encrypt-then-MAC, CBC + CBC-MAC with the same key
# Adapted from V. T. Hoang, CIS 5371 lecture notes (FSU).
# Run: python run_game.py A4 starters/A4.py
def attack(oracle) -> dict[str, bytes]:
    # Messages are exactly 3 blocks; the ciphertext ends with a 16-byte CBC-MAC tag.
    # You may call oracle.encrypt once.
    # Helpers in scope: xor, blocks, concat, equal, complement, fill.
    M = bytes(32)  # whole 16-byte blocks
    # C = oracle.encrypt(M)
    # parts = blocks(C)
    # TODO: build a ciphertext that the encryption oracle never returned but that decrypts.
    ciphertext = bytes(48)
    return {"ciphertext": ciphertext}
