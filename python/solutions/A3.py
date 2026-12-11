# A3 · Dual Counter warm-up (checksum block)
# Adapted from V. T. Hoang, CIS 5371 lecture notes (FSU).
# Run: python run_game.py A3 solutions/A3.py
# A3 · A DATA BLOCK THAT IS ALSO A CHECKSUM BLOCK
#
# Every block, checksum included, is whitened by its own position’s X_i. Encrypt A, B, A ⊕ B:
# the third data block sits at position 3 and holds A ⊕ B, which is exactly the checksum of A,
# B. Truncate after it: X0 ‖ C1 ‖ C2 ‖ C3 decrypts to A, B with a valid checksum block. The
# attack does not depend on how X_i is computed.
#
# Stated value: Success probability 1.

def attack(oracle) -> dict[str, bytes]:
    # encrypt A, B, A xor B; block 3 is then the checksum block of A, B
    A, B = fill(16, 1), fill(16, 2)
    C = blocks(oracle.encrypt(A + B + xor(A, B)))
    return {"ciphertext": C[0] + C[1] + C[2] + C[3]}
