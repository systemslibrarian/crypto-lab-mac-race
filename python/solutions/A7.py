# A7 · Dual Counter Mode, Variant 1: recover x0
# Adapted from V. T. Hoang, CIS 5371 lecture notes (FSU).
# Run: python run_game.py A7 solutions/A7.py
# A7 · DCM VARIANT 1: RECOVER x0, THEN TURN A DATA BLOCK INTO A CHECKSUM BLOCK
#
# Encrypt ⟨0⟩ and ⟨0, 0⟩. Block 2 of the first is the checksum block E(x2) ⊕ x0; block 2 of
# the second is the data block E(x2) ⊕ x2. Their XOR is x0 ⊕ x2 = (1 + t²)·x0, and 1 + t² is
# invertible, so x0 = (x0 ⊕ x2)·(1 + t²)⁻¹. Now encrypt ⟨a, a⟩ and replace its second block E2
# by E2 ⊕ x0 ⊕ x2: the note’s forgery ⟨E1, E2 ⊕ x0 ⊕ x2⟩ decrypts to the one-block message ⟨a⟩
# with a valid checksum, because the second block now reads as a checksum block holding a.
# This attack does depend on f, which is why the code needs the field arithmetic.
#
# Stated value: Success probability 1.

async def attack(oracle):
    # x0 xor x2 from <0> and <0,0>; x0 = (x0 xor x2) * (1 + t^2)^-1
    c = blocks(await oracle.encrypt(bytes(16)))
    d = blocks(await oracle.encrypt(bytes(32)))
    one_plus_t2 = (5).to_bytes(16, "big")
    x0 = await oracle.gfMul(xor(c[1], d[1]), await oracle.gfInv(one_plus_t2))
    x2 = await oracle.mulT(await oracle.mulT(x0))
    # the note's forgery: <E1, E2 xor x0 xor x2> decrypts to <a>
    a = fill(16, 1)
    e = blocks(await oracle.encrypt(a + a))
    return {"ciphertext": e[0] + xor(e[1], x0, x2)}
