# A5 · Encrypt-then-MAC with the IV left out of the MAC
# Adapted from V. T. Hoang, CIS 5371 lecture notes (FSU).
# Run: python run_game.py A5 starters/A5.py
def attack(oracle) -> dict[str, bytes]:
    # The ciphertext ends with a 32-byte HMAC tag over C1..Cm.
    # You may call oracle.encrypt once.
    # Helpers in scope: xor, blocks, concat, equal, complement, fill.
    M = bytes(32)  # whole 16-byte blocks
    # C = oracle.encrypt(M)
    # parts = blocks(C)
    # TODO: build a ciphertext that the encryption oracle never returned but that decrypts.
    ciphertext = bytes(48)
    return {"ciphertext": ciphertext}
