# A5 · Encrypt-then-MAC with the IV left out of the MAC
# Adapted from V. T. Hoang, CIS 5371 lecture notes (FSU).
# Run: python run_game.py A5 solutions/A5.py
# A5 · CHANGE THE UNAUTHENTICATED IV
#
# The MAC covers C1..Cm but not C0. Flipping a bit of C0 changes no MAC input, so the tag
# still verifies, and decryption accepts a ciphertext the oracle never returned (its first
# plaintext block flips the same bit). Encrypt-then-MAC must authenticate everything the
# decryptor uses, the IV included.
#
# Stated value: Success probability 1.

def attack(oracle) -> dict[str, bytes]:
    # change the unauthenticated IV
    C = oracle.encrypt(bytes(16))
    forged = bytes([C[0] ^ 1]) + C[1:]
    return {"ciphertext": forged}
