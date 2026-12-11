# M3 · Encrypted CBC-MAC with the same key
# Adapted from V. T. Hoang, CIS 5371 lecture notes (FSU).
# Run: python run_game.py M3 starters/M3.py
def attack(oracle) -> dict[str, bytes]:
    # The final encryption reuses the CBC-MAC key.
    # You may call oracle.tag at most 1 time.
    # Helpers in scope: xor, blocks, concat, equal, complement, fill.
    message = fill(16, 1) + fill(16, 2)  # the message you will submit; it must be new
    # t = oracle.tag(bytes(16))
    # TODO: compute a tag the verifier will accept for your new message.
    tag = bytes(16)
    return {"message": message, "tag": tag}
