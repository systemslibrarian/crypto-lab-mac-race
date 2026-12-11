# Raw CBC-MAC · variable-length receiver
# Adapted from V. T. Hoang, CIS 5371 lecture notes (FSU).
# Run: python run_game.py RAW solutions/RAW.py
def attack(oracle) -> dict[str, bytes]:
    message = bytes(16)
    tag = oracle.tag(message)
    forged = message + xor(message, tag)
    return {"message": forged, "tag": tag}
