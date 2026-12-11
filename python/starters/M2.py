# M2 · Plain CBC-MAC on variable-length messages
# Adapted from V. T. Hoang, CIS 5371 lecture notes (FSU).
# Run: python run_game.py M2 starters/M2.py
def attack(oracle) -> dict[str, bytes]:
    # Plain CBC-MAC accepts messages of any whole-block length.
    # You may call oracle.tag at most 1 time.
    # Helpers in scope: xor, blocks, concat, equal, complement, fill.
    message = fill(16, 1) + fill(16, 2)  # the message you will submit; it must be new
    # t = oracle.tag(bytes(16))
    # TODO: compute a tag the verifier will accept for your new message.
    tag = bytes(16)
    return {"message": message, "tag": tag}
