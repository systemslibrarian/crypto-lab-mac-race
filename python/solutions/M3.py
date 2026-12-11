# M3 · Encrypted CBC-MAC with the same key
# Adapted from V. T. Hoang, CIS 5371 lecture notes (FSU).
# Run: python run_game.py M3 solutions/M3.py
# M3 · THE FINAL ENCRYPTION IS ONE MORE CHAIN STEP
#
# With the same key, E_K(CBC_K(M)) = CBC_K(M ‖ 0ⁿ): the final call is just another chain step
# on a zero block. For one block M, T = E(E(M)). Then M ‖ 0ⁿ ‖ (T ⊕ M) chains E(M), E(E(M)) =
# T, E(T ⊕ T ⊕ M) = E(M), and the final call gives E(E(M)) = T again.
#
# Stated value: Success probability 1.

def attack(oracle) -> dict[str, bytes]:
    # tag(M) = CBC(M || 0); M || 0 || (T xor M) runs E(M), T, E(M), then E gives T
    M = fill(16, 3)
    T = oracle.tag(M)
    return {"message": M + bytes(16) + xor(T, M), "tag": T}
