# A2 · CBC with a hash redundancy block h(M)
# Adapted from V. T. Hoang, CIS 5371 lecture notes (FSU).
# Run: python run_game.py A2 starters/A2.py
def attack(oracle) -> dict[str, bytes]:
    # Decryption accepts when the last plaintext block equals h(the blocks before it). Free: await oracle.h(M).
    # You may call oracle.encrypt once.
    # Helpers in scope: xor, blocks, concat, equal, complement, fill.
    M = bytes(32)  # whole 16-byte blocks
    # C = oracle.encrypt(M)
    # parts = blocks(C)
    # TODO: build a ciphertext that the encryption oracle never returned but that decrypts.
    ciphertext = bytes(48)
    return {"ciphertext": ciphertext}
