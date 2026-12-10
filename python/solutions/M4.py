# M4 · CBC-MAC with the block count appended
# Adapted from V. T. Hoang, CIS 5371 lecture notes (FSU).
# Run: python run_game.py M4 solutions/M4.py
# M4 · SPLICE AFTER THE LENGTH BLOCK
#
# An appended length block is just a block in the middle of a longer message. Ta = CBC(a ‖
# ⟨1⟩) and Tb = CBC(b ‖ ⟨1⟩) are chain values. Query T = CBC(a ‖ ⟨1⟩ ‖ c ‖ ⟨3⟩); then b ‖ ⟨1⟩
# ‖ (c ⊕ Ta ⊕ Tb) is three blocks, so the MAC appends ⟨3⟩, and its chain enters the third
# block with Tb, giving E(c ⊕ Ta): exactly the chain of the queried message from there on. Its
# tag is T.
#
# Stated value: Success probability 1.

async def attack(oracle):
    # splice after the length block <1>
    one = (1).to_bytes(16, "big")
    a, b, c = fill(16, 1), fill(16, 2), fill(16, 9)
    Ta = await oracle.tag(a)
    Tb = await oracle.tag(b)
    T = await oracle.tag(a + one + c)
    return {"message": b + one + xor(c, Ta, Tb), "tag": T}
