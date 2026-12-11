# M5 · Encrypted CBC-MAC with 0* padding
# Adapted from V. T. Hoang, CIS 5371 lecture notes (FSU).
# Run: python run_game.py M5 solutions/M5.py
# M5 · TWO MESSAGES, ONE PADDED BLOCK
#
# Padding with zero bytes is not injective: fifteen zero bytes are padded to the sixteen-zero
# block, which is also the aligned message 0¹⁶ left unpadded. The two different messages run
# through exactly the same MAC computation, so the tag of one is the tag of the other.
#
# Stated value: Success probability 1.

def attack(oracle) -> dict[str, bytes]:
    # 15 zero bytes and 16 zero bytes pad to the same block
    T = oracle.tag(bytes(15))
    return {"message": bytes(16), "tag": T}
