# M1 · XOR-MAC: T = E_K(M1) ⊕ … ⊕ E_K(Mm)
# Adapted from V. T. Hoang, CIS 5371 lecture notes (FSU).
# Run: python run_game.py M1 starters/M1.py
def attack(oracle) -> dict[str, bytes]:
    # No tag queries: find a message whose tag you know without the key.
    # You may call oracle.tag at most 0 times (no tag queries at all).
    # Helpers in scope: xor, blocks, concat, equal, complement, fill.
    message = fill(16, 1) + fill(16, 2)  # the message you will submit; it must be new
    # t = oracle.tag(bytes(16))
    # TODO: compute a tag the verifier will accept for your new message.
    tag = bytes(16)
    return {"message": message, "tag": tag}
