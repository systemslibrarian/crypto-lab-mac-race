# M6 · Secret-prefix MAC: T = SHA-256(K ‖ x)
# Adapted from V. T. Hoang, CIS 5371 lecture notes (FSU).
# Run: python run_game.py M6 starters/M6.py
def attack(oracle) -> dict[str, bytes]:
    # Public tools: await oracle.pad(n), await oracle.resume(digest, n, suffix).
    # You may call oracle.tag at most 1 time.
    # Helpers in scope: xor, blocks, concat, equal, complement, fill.
    message = fill(16, 1) + fill(16, 2)  # the message you will submit; it must be new
    # t = oracle.tag(bytes(16))
    # TODO: compute a tag the verifier will accept for your new message.
    tag = bytes(32)
    return {"message": message, "tag": tag}
