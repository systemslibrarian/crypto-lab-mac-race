# AES-CMAC · independent-key control
# Adapted from V. T. Hoang, CIS 5371 lecture notes (FSU).
# Run: python run_game.py CMAC solutions/CMAC.py
# This diagnostic tries the raw-CBC-MAC extension; it is expected to lose.

def attack(oracle) -> dict[str, bytes]:
    message = bytes(16)
    tag = oracle.tag(message)
    forged = message + xor(message, tag)
    return {"message": forged, "tag": tag}
