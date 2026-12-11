# A4 · Encrypt-then-MAC, CBC + CBC-MAC with the same key
# Adapted from V. T. Hoang, CIS 5371 lecture notes (FSU).
# Run: python run_game.py A4 solutions/A4.py
# A4 · THE ENCRYPTION ORACLE COMPUTES THE MAC’S CHAIN
#
# With one key, CBC encryption and CBC-MAC run the same E_K. Encrypt M = 0ⁿ ‖ 0ⁿ ‖ 0ⁿ: then C1
# = E(C0), C2 = E(C1), C3 = E(C2). Submit C0 ‖ 0ⁿ ‖ 0ⁿ ‖ (C2 ⊕ C3) with tag C3: its MAC chain
# is E(C0) = C1, E(C1 ⊕ 0ⁿ) = C2, E(C2 ⊕ 0ⁿ) = C3, then E(C3 ⊕ C2 ⊕ C3) = E(C2) = C3. The tag
# equation is certain. Freshness can fail only in the degenerate case where the fresh IV is
# zero and E_K(0ⁿ) is zero; for each fixed key, a uniform 128-bit IV therefore gives success
# at least 1 − 2⁻¹²⁸. Encrypt-then-MAC needs independent keys.
#
# Stated value: Success probability at least 1 − 2⁻¹²⁸.

def attack(oracle) -> dict[str, bytes]:
    # with M = 0, the encryption hands out E on the MAC's own chain
    C0, C1, C2, C3 = blocks(oracle.encrypt(bytes(48)))[:4]  # the fifth block is the tag
    return {"ciphertext": C0 + bytes(16) + bytes(16) + xor(C2, C3) + C3}
