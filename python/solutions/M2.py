# M2 · Plain CBC-MAC on variable-length messages
# Adapted from V. T. Hoang, CIS 5371 lecture notes (FSU).
# Run: python run_game.py M2 solutions/M2.py
# M2 · EXTEND A ONE-BLOCK MESSAGE
#
# Ask for T = E_K(X) on one block X. For the two-block message X ‖ (X ⊕ T), the chain is
# E_K(X) = T, then E_K(T ⊕ X ⊕ T) = E_K(X) = T. So T is also the tag of the longer,
# never-queried message. Plain CBC-MAC is secure only for messages of one fixed length.
#
# Stated value: Success probability 1.

def attack(oracle) -> dict[str, bytes]:
    # T = E(X); then X || (X xor T) chains back to E(X) = T
    X = fill(16, 7)
    T = oracle.tag(X)
    return {"message": X + xor(X, T), "tag": T}
