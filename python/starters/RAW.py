# Raw CBC-MAC · variable-length receiver
# Adapted from V. T. Hoang, CIS 5371 lecture notes (FSU).
# Run: python run_game.py RAW starters/RAW.py
def attack(oracle) -> dict[str, bytes]:
    message = bytes(16)
    # You can ask: tag = oracle.tag(message)
    # Return a valid tag for a message you never asked the oracle to tag.
    import secrets
    tag = secrets.token_bytes(16)
    return {"message": message, "tag": tag}
