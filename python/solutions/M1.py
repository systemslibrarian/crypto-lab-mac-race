# M1 · XOR-MAC: T = E_K(M1) ⊕ … ⊕ E_K(Mm)
# Adapted from V. T. Hoang, CIS 5371 lecture notes (FSU).
# Run: python run_game.py M1 solutions/M1.py
# M1 · A REPEATED BLOCK CANCELS
#
# The tag is the XOR of E_K over the blocks, and E_K(B) ⊕ E_K(B) = 0ⁿ. So any message made of
# one block written twice has the all-zero tag, whatever the key. No query is needed.
#
# Stated value: Success probability 1.

def attack(oracle) -> dict[str, bytes]:
    # E_K(B) xor E_K(B) = 0, so B||B has the all-zero tag
    return {"message": bytes(32), "tag": bytes(16)}
