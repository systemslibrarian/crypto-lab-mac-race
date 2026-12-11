# A6 · Dual Counter Mode, Variant 1: splicing
# Adapted from V. T. Hoang, CIS 5371 lecture notes (FSU).
# Run: python run_game.py A6 solutions/A6.py
# A6 · DCM VARIANT 1: SPLICE IN ANOTHER MESSAGE’S CHECKSUM BLOCK
#
# Variant 1 reuses x0 for every message, so the checksum block of a j-block message, E(Σ ⊕
# x_{j+1}) ⊕ x0, depends only on Σ and j. Encrypt P = ⟨a, a, z⟩ (its first two blocks XOR to
# 0ⁿ) and Q = ⟨0ⁿ, 0ⁿ⟩ (checksum 0ⁿ). Then ⟨C1, C2, D3⟩ decrypts to the truncation ⟨a, a⟩,
# whose checksum 0ⁿ matches D3. This is the note’s splicing attack; it uses only the reuse of
# x0, not how x_1 … x_4 are computed.
#
# Stated value: Success probability 1.

def attack(oracle) -> dict[str, bytes]:
    # the note's splicing: P = <a, a, z> and Q = <0, 0> share checksum 0 after two blocks
    a, z = fill(16, 1), fill(16, 2)
    C = blocks(oracle.encrypt(a + a + z))
    D = blocks(oracle.encrypt(bytes(32)))
    return {"ciphertext": C[0] + C[1] + D[2]}
