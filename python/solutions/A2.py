# A2 · CBC with a hash redundancy block h(M)
# Adapted from V. T. Hoang, CIS 5371 lecture notes (FSU).
# Run: python run_game.py A2 solutions/A2.py
# A2 · ENCRYPT A MESSAGE THAT ALREADY ENDS IN ITS HASH
#
# An unkeyed hash is computable by the attacker. Encrypt A ‖ h(A): the scheme appends h(A ‖
# h(A)) and returns C0 C1 C2 C3. Drop the last block: C0 C1 C2 decrypts to A ‖ h(A), and its
# last block is exactly h of the rest. Redundancy anyone can compute is not authentication.
#
# Stated value: Success probability 1.

def attack(oracle) -> dict[str, bytes]:
    # encrypt A || h(A) and drop the last block
    A = fill(16, 5)
    C = blocks(oracle.encrypt(A + oracle.h(A)))
    return {"ciphertext": C[0] + C[1] + C[2]}
