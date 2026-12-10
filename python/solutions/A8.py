# A8 · Dual Counter Mode, Variant 2: forge a packet
# Adapted from V. T. Hoang, CIS 5371 lecture notes (FSU).
# Run: python run_game.py A8 solutions/A8.py
# A8 · DCM VARIANT 2: SHIFT A PACKET TO ANOTHER SEQUENCE NUMBER
#
# With SEQ_P = 100…0 and SEQ_Q = 110…0 the headers differ, word by word, by c = ⟨010…0, 0,
# 110…0, 0⟩. When the additions x0 + H happen to act like XOR, y0_Q = y0_P ⊕ c and, f being
# linear, y_i_Q = y_i_P ⊕ fⁱ(c). Encrypt P = ⟨P1, P2⟩ under SEQ_P and Q = ⟨Q1, Q2⟩ under SEQ_Q
# with Q1 ⊕ Q2 = P1 ⊕ P2 ⊕ f(c) ⊕ f²(c). The forgery ⟨C1 ⊕ f(c), C2 ⊕ f²(c), D3⟩ under SEQ_Q
# decrypts to ⟨P1 ⊕ f(c), P2 ⊕ f²(c)⟩ and its checksum matches D3. The note says the relation
# holds when three bits of y0_P are zero (1/8); a carry out of bit 31 is discarded modulo 2³²,
# so only two bits matter and the exact probability is 1/4.
#
# Stated value: Success probability 1/4 (the note’s sufficient condition gives 1/8).

async def attack(oracle):
    # the note's sequence numbers and c = H_Q - H_P, word by word
    SEQ_P, SEQ_Q = 0x80000000, 0xC0000000
    c = bytes.fromhex("40000000" "00000000" "c0000000" "00000000")
    fc = await oracle.mulT(c)
    f2c = await oracle.mulT(fc)
    P1, P2 = fill(16, 1), fill(16, 2)
    C = blocks(await oracle.encrypt(SEQ_P, P1 + P2))
    Q1 = P1
    Q2 = xor(P1, P2, fc, f2c, Q1)
    D = blocks(await oracle.encrypt(SEQ_Q, Q1 + Q2))
    return {"seq": SEQ_Q, "ciphertext": xor(C[0], fc) + xor(C[1], f2c) + D[2]}
