# A8 · Dual Counter Mode, Variant 2: forge a packet
# Adapted from V. T. Hoang, CIS 5371 lecture notes (FSU).
# Run: python run_game.py A8 starters/A8.py
async def attack(oracle):
    # Variant 2: oracle.encrypt(seq, M) encrypts packet number seq. Each seq once, at most 2 calls.
    # Free public tools: await oracle.mulT(x), await oracle.gfMul(a, b), await oracle.gfInv(a).
    # Helpers in scope: xor, blocks, concat, equal, complement, fill.
    M = bytes(32)
    # C = await oracle.encrypt(0x80000000, M)
    # TODO: forge a packet under a sequence number you used, with contents never sent under it.
    return {"seq": 1, "ciphertext": bytes(48)}
