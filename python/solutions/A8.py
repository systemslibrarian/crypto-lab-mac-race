# A8 · Dual Counter Mode, Variant 2: forge a packet
# Adapted from V. T. Hoang, CIS 5371 lecture notes (FSU).
# Run: python run_game.py A8 solutions/A8.py
# A8 · DCM VARIANT 2: SHIFT A PACKET TO ANOTHER SEQUENCE NUMBER
#
# With SEQ_P = 100…0 and SEQ_Q = 110…0 the headers differ, word by word, by c = ⟨010…0, 0,
# 110…0, 0⟩. When the additions x0 + H happen to act like XOR, y0_Q = y0_P ⊕ c and, f being
# linear, y_i_Q = y_i_P ⊕ fⁱ(c). Encrypt P = ⟨P1, P2⟩ under SEQ_P and Q = ⟨Q1, Q2⟩ under SEQ_Q
# with Q1 ⊕ Q2 = P1 ⊕ P2 ⊕ f(c) ⊕ f²(c). The forgery ⟨C1 ⊕ f(c), C2 ⊕ f²(c), D3⟩ under SEQ_Q
# decrypts to ⟨P1 ⊕ f(c), P2 ⊕ f²(c)⟩ and its checksum matches D3. The note gives a sufficient
# three-bit condition and therefore a 1/8 lower bound. Under this lab’s exact 32-bit-word
# construction, discarding the carry out of bit 31 removes one of those restrictions, so the
# alignment event has probability exactly 1/4. That proves the attack succeeds with
# probability at least 1/4; it does not rule out additional success outside the alignment
# event. Note for instructors: 1/4 belongs to the note’s sequence numbers. With SEQ_P = 000…0
# and SEQ_Q = 100…0 (0 and 0x80000000) the headers differ only in bit 31 of two words, where
# the carry is always discarded, so adding is the same as XOR and c = ⟨100…0, 0, 100…0, 0⟩.
# The same attack then wins every game, so expect some students to report 100%.
#
# Stated value: Success probability at least 1/4 (the note’s sufficient condition gives 1/8).

def attack(oracle) -> dict[str, int | bytes]:
    # the note's sequence numbers and c = H_Q - H_P, word by word
    SEQ_P, SEQ_Q = 0x80000000, 0xC0000000
    c = bytes.fromhex("40000000" "00000000" "c0000000" "00000000")
    fc = oracle.mulT(c)
    f2c = oracle.mulT(fc)
    P1, P2 = fill(16, 1), fill(16, 2)
    C = blocks(oracle.encrypt(SEQ_P, P1 + P2))
    Q1 = P1
    Q2 = xor(P1, P2, fc, f2c, Q1)
    D = blocks(oracle.encrypt(SEQ_Q, Q1 + Q2))
    return {"seq": SEQ_Q, "ciphertext": xor(C[0], fc) + xor(C[1], f2c) + D[2]}
