# A1 · CBC with a 0ⁿ redundancy block
# Adapted from V. T. Hoang, CIS 5371 lecture notes (FSU).
# Run: python run_game.py A1 solutions/A1.py
# A1 · START DECRYPTION ONE BLOCK LATER
#
# In CBC, any block can serve as the IV of the blocks after it. Encrypt 0ⁿ ‖ 0ⁿ: the plaintext
# is 0ⁿ ‖ 0ⁿ ‖ 0ⁿ (the redundancy block appended), giving C0 C1 C2 C3. Then C1 ‖ C2 ‖ C3
# decrypts, with C1 as the IV, to 0ⁿ ‖ 0ⁿ, whose last block is the required 0ⁿ.
#
# Stated value: Success probability 1.

def attack(oracle) -> dict[str, bytes]:
    # encrypt 0^n 0^n; C1 C2 C3 is a valid ciphertext of 0^n under IV C1
    C = blocks(oracle.encrypt(bytes(32)))
    return {"ciphertext": C[1] + C[2] + C[3]}
