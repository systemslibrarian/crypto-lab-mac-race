/**
 * Worked solutions for the lecture-note exercises (M1–M6, A1–A8), in
 * Production Python plus test-only JavaScript compatibility sources, with the reasoning a student is expected to write.
 *
 * They ship in the page on purpose. Until December 2026 they lived only in the
 * tests; Prof. Hoang's answer (10 Dec 2026) was that the exercises are done in
 * class for no credit and "revealing solutions is fine". The page shows them
 * behind "Show solution", and the instructor worksheet prints them. The tests
 * run these exact programs (e2e/lecture/ and python/tests/).
 */
export interface LectureSolution {
  readonly title: string;
  readonly prediction: string;
  readonly explanation: string;
  readonly js: string;
  readonly python: string;
}

const ONE = 'Success probability 1.';

export const LECTURE_SOLUTIONS: Readonly<Record<string, LectureSolution>> = {
  'xor-mac': {
    title: 'M1 · A REPEATED BLOCK CANCELS',
    prediction: ONE,
    explanation: 'The tag is the XOR of E_K over the blocks, and E_K(B) ⊕ E_K(B) = 0ⁿ. So any message made of one block written twice has the all-zero tag, whatever the key. No query is needed.',
    js: `async function attack(oracle) {
  // E_K(B) xor E_K(B) = 0, so B||B has the all-zero tag
  return { message: bytes(32), tag: bytes(16) };
}`,
    python: `def attack(oracle) -> dict[str, bytes]:
    # E_K(B) xor E_K(B) = 0, so B||B has the all-zero tag
    return {"message": bytes(32), "tag": bytes(16)}
`,
  },
  'cbc-mac-variable': {
    title: 'M2 · EXTEND A ONE-BLOCK MESSAGE',
    prediction: ONE,
    explanation: 'Ask for T = E_K(X) on one block X. For the two-block message X ‖ (X ⊕ T), the chain is E_K(X) = T, then E_K(T ⊕ X ⊕ T) = E_K(X) = T. So T is also the tag of the longer, never-queried message. Plain CBC-MAC is secure only for messages of one fixed length.',
    js: `async function attack(oracle) {
  // T = E(X); then X || (X xor T) chains back to E(X) = T
  const X = bytes(16, 7);
  const T = await oracle.tag(X);
  return { message: concat(X, xor(X, T)), tag: T };
}`,
    python: `def attack(oracle) -> dict[str, bytes]:
    # T = E(X); then X || (X xor T) chains back to E(X) = T
    X = fill(16, 7)
    T = oracle.tag(X)
    return {"message": X + xor(X, T), "tag": T}
`,
  },
  'ecbc-same-key': {
    title: 'M3 · THE FINAL ENCRYPTION IS ONE MORE CHAIN STEP',
    prediction: ONE,
    explanation: 'With the same key, E_K(CBC_K(M)) = CBC_K(M ‖ 0ⁿ): the final call is just another chain step on a zero block. For one block M, T = E(E(M)). Then M ‖ 0ⁿ ‖ (T ⊕ M) chains E(M), E(E(M)) = T, E(T ⊕ T ⊕ M) = E(M), and the final call gives E(E(M)) = T again.',
    js: `async function attack(oracle) {
  // tag(M) = CBC(M || 0); M || 0 || (T xor M) runs E(M), T, E(M), then E gives T
  const M = bytes(16, 3);
  const T = await oracle.tag(M);
  return { message: concat(M, bytes(16), xor(T, M)), tag: T };
}`,
    python: `def attack(oracle) -> dict[str, bytes]:
    # tag(M) = CBC(M || 0); M || 0 || (T xor M) runs E(M), T, E(M), then E gives T
    M = fill(16, 3)
    T = oracle.tag(M)
    return {"message": M + bytes(16) + xor(T, M), "tag": T}
`,
  },
  'cbc-mac-count-appended': {
    title: 'M4 · SPLICE AFTER THE LENGTH BLOCK',
    prediction: ONE,
    explanation: 'An appended length block is just a block in the middle of a longer message. Ta = CBC(a ‖ ⟨1⟩) and Tb = CBC(b ‖ ⟨1⟩) are chain values. Query T = CBC(a ‖ ⟨1⟩ ‖ c ‖ ⟨3⟩); then b ‖ ⟨1⟩ ‖ (c ⊕ Ta ⊕ Tb) is three blocks, so the MAC appends ⟨3⟩, and its chain enters the third block with Tb, giving E(c ⊕ Ta): exactly the chain of the queried message from there on. Its tag is T.',
    js: `async function attack(oracle) {
  // splice after the length block <1>
  const one = bytes(16); one[15] = 1;
  const a = bytes(16, 1), b = bytes(16, 2), c = bytes(16, 9);
  const Ta = await oracle.tag(a);
  const Tb = await oracle.tag(b);
  const T = await oracle.tag(concat(a, one, c));
  return { message: concat(b, one, xor(c, Ta, Tb)), tag: T };
}`,
    python: `def attack(oracle) -> dict[str, bytes]:
    # splice after the length block <1>
    one = (1).to_bytes(16, "big")
    a, b, c = fill(16, 1), fill(16, 2), fill(16, 9)
    Ta = oracle.tag(a)
    Tb = oracle.tag(b)
    T = oracle.tag(a + one + c)
    return {"message": b + one + xor(c, Ta, Tb), "tag": T}
`,
  },
  'ecbc-zero-padding': {
    title: 'M5 · TWO MESSAGES, ONE PADDED BLOCK',
    prediction: ONE,
    explanation: 'Padding with zero bytes is not injective: fifteen zero bytes are padded to the sixteen-zero block, which is also the aligned message 0¹⁶ left unpadded. The two different messages run through exactly the same MAC computation, so the tag of one is the tag of the other.',
    js: `async function attack(oracle) {
  // 15 zero bytes and 16 zero bytes pad to the same block
  const T = await oracle.tag(bytes(15));
  return { message: bytes(16), tag: T };
}`,
    python: `def attack(oracle) -> dict[str, bytes]:
    # 15 zero bytes and 16 zero bytes pad to the same block
    T = oracle.tag(bytes(15))
    return {"message": bytes(16), "tag": T}
`,
  },
  'secret-prefix-sha256': {
    title: 'M6 · LENGTH EXTENSION',
    prediction: ONE,
    explanation: 'SHA-256’s output is its whole internal state after the padded input. From T = SHA-256(K ‖ x) and the public key length, anyone can continue hashing from T as if the input had been K ‖ x ‖ pad: the tag of x ‖ pad ‖ suffix is SHA-256 resumed from T over suffix. HMAC exists to prevent this.',
    js: `async function attack(oracle) {
  // length extension past the 16-byte key
  const x = hex('01');
  const T = await oracle.tag(x);
  const glue = await oracle.pad(16 + x.length);
  const suffix = hex('2661646d696e3d31');
  const tag = await oracle.resume(T, 16 + x.length + glue.length, suffix);
  return { message: concat(x, glue, suffix), tag };
}`,
    python: `def attack(oracle) -> dict[str, bytes]:
    # length extension past the 16-byte key
    x = bytes.fromhex("01")
    T = oracle.tag(x)
    glue = oracle.pad(16 + len(x))
    suffix = b"&admin=1"
    tag = oracle.resume(T, 16 + len(x) + len(glue), suffix)
    return {"message": x + glue + suffix, "tag": tag}
`,
  },
  'cbc-zero-block': {
    title: 'A1 · START DECRYPTION ONE BLOCK LATER',
    prediction: ONE,
    explanation: 'In CBC, any block can serve as the IV of the blocks after it. Encrypt 0ⁿ ‖ 0ⁿ: the plaintext is 0ⁿ ‖ 0ⁿ ‖ 0ⁿ (the redundancy block appended), giving C0 C1 C2 C3. Then C1 ‖ C2 ‖ C3 decrypts, with C1 as the IV, to 0ⁿ ‖ 0ⁿ, whose last block is the required 0ⁿ.',
    js: `async function attack(oracle) {
  // encrypt 0^n 0^n; C1 C2 C3 is a valid ciphertext of 0^n under IV C1
  const C = blocks(await oracle.encrypt(bytes(32)));
  return { ciphertext: concat(C[1], C[2], C[3]) };
}`,
    python: `def attack(oracle) -> dict[str, bytes]:
    # encrypt 0^n 0^n; C1 C2 C3 is a valid ciphertext of 0^n under IV C1
    C = blocks(oracle.encrypt(bytes(32)))
    return {"ciphertext": C[1] + C[2] + C[3]}
`,
  },
  'cbc-hash-redundancy': {
    title: 'A2 · ENCRYPT A MESSAGE THAT ALREADY ENDS IN ITS HASH',
    prediction: ONE,
    explanation: 'An unkeyed hash is computable by the attacker. Encrypt A ‖ h(A): the scheme appends h(A ‖ h(A)) and returns C0 C1 C2 C3. Drop the last block: C0 C1 C2 decrypts to A ‖ h(A), and its last block is exactly h of the rest. Redundancy anyone can compute is not authentication.',
    js: `async function attack(oracle) {
  // encrypt A || h(A) and drop the last block
  const A = bytes(16, 5);
  const C = blocks(await oracle.encrypt(concat(A, await oracle.h(A))));
  return { ciphertext: concat(C[0], C[1], C[2]) };
}`,
    python: `def attack(oracle) -> dict[str, bytes]:
    # encrypt A || h(A) and drop the last block
    A = fill(16, 5)
    C = blocks(oracle.encrypt(A + oracle.h(A)))
    return {"ciphertext": C[0] + C[1] + C[2]}
`,
  },
  'dual-counter-warmup': {
    title: 'A3 · A DATA BLOCK THAT IS ALSO A CHECKSUM BLOCK',
    prediction: ONE,
    explanation: 'Every block, checksum included, is whitened by its own position’s X_i. Encrypt A, B, A ⊕ B: the third data block sits at position 3 and holds A ⊕ B, which is exactly the checksum of A, B. Truncate after it: X0 ‖ C1 ‖ C2 ‖ C3 decrypts to A, B with a valid checksum block. The attack does not depend on how X_i is computed.',
    js: `async function attack(oracle) {
  // encrypt A, B, A xor B; block 3 is then the checksum block of A, B
  const A = bytes(16, 1), B = bytes(16, 2);
  const C = blocks(await oracle.encrypt(concat(A, B, xor(A, B))));
  return { ciphertext: concat(C[0], C[1], C[2], C[3]) };
}`,
    python: `def attack(oracle) -> dict[str, bytes]:
    # encrypt A, B, A xor B; block 3 is then the checksum block of A, B
    A, B = fill(16, 1), fill(16, 2)
    C = blocks(oracle.encrypt(A + B + xor(A, B)))
    return {"ciphertext": C[0] + C[1] + C[2] + C[3]}
`,
  },
  'etm-same-key': {
    title: 'A4 · THE ENCRYPTION ORACLE COMPUTES THE MAC’S CHAIN',
    prediction: 'Success probability at least 1 − 2⁻¹²⁸.',
    explanation: 'With one key, CBC encryption and CBC-MAC run the same E_K. Encrypt M = 0ⁿ ‖ 0ⁿ ‖ 0ⁿ: then C1 = E(C0), C2 = E(C1), C3 = E(C2). Submit C0 ‖ 0ⁿ ‖ 0ⁿ ‖ (C2 ⊕ C3) with tag C3: its MAC chain is E(C0) = C1, E(C1 ⊕ 0ⁿ) = C2, E(C2 ⊕ 0ⁿ) = C3, then E(C3 ⊕ C2 ⊕ C3) = E(C2) = C3. The tag equation is certain. Freshness can fail only in the degenerate case where the fresh IV is zero and E_K(0ⁿ) is zero; for each fixed key, a uniform 128-bit IV therefore gives success at least 1 − 2⁻¹²⁸. Encrypt-then-MAC needs independent keys.',
    js: `async function attack(oracle) {
  // with M = 0, the encryption hands out E on the MAC's own chain
  const [C0, C1, C2, C3] = blocks(await oracle.encrypt(bytes(48)));
  return { ciphertext: concat(C0, bytes(16), bytes(16), xor(C2, C3), C3) };
}`,
    python: `def attack(oracle) -> dict[str, bytes]:
    # with M = 0, the encryption hands out E on the MAC's own chain
    C0, C1, C2, C3 = blocks(oracle.encrypt(bytes(48)))[:4]  # the fifth block is the tag
    return {"ciphertext": C0 + bytes(16) + bytes(16) + xor(C2, C3) + C3}
`,
  },
  'etm-iv-unauthenticated': {
    title: 'A5 · CHANGE THE UNAUTHENTICATED IV',
    prediction: ONE,
    explanation: 'The MAC covers C1..Cm but not C0. Flipping a bit of C0 changes no MAC input, so the tag still verifies, and decryption accepts a ciphertext the oracle never returned (its first plaintext block flips the same bit). Encrypt-then-MAC must authenticate everything the decryptor uses, the IV included.',
    js: `async function attack(oracle) {
  // change the unauthenticated IV
  const C = await oracle.encrypt(bytes(16));
  const forged = C.slice();
  forged[0] = forged[0] ^ 1;
  return { ciphertext: forged };
}`,
    python: `def attack(oracle) -> dict[str, bytes]:
    # change the unauthenticated IV
    C = oracle.encrypt(bytes(16))
    forged = bytes([C[0] ^ 1]) + C[1:]
    return {"ciphertext": forged}
`,
  },
  'dcm-v1-splice': {
    title: 'A6 · DCM VARIANT 1: SPLICE IN ANOTHER MESSAGE’S CHECKSUM BLOCK',
    prediction: ONE,
    explanation: 'Variant 1 reuses x0 for every message, so the checksum block of a j-block message, E(Σ ⊕ x_{j+1}) ⊕ x0, depends only on Σ and j. Encrypt P = ⟨a, a, z⟩ (its first two blocks XOR to 0ⁿ) and Q = ⟨0ⁿ, 0ⁿ⟩ (checksum 0ⁿ). Then ⟨C1, C2, D3⟩ decrypts to the truncation ⟨a, a⟩, whose checksum 0ⁿ matches D3. This is the note’s splicing attack; it uses only the reuse of x0, not how x_1 … x_4 are computed.',
    js: `async function attack(oracle) {
  // the note's splicing: P = <a, a, z> and Q = <0, 0> share checksum 0 after two blocks
  const a = bytes(16, 1), z = bytes(16, 2);
  const C = blocks(await oracle.encrypt(concat(a, a, z)));
  const D = blocks(await oracle.encrypt(bytes(32)));
  return { ciphertext: concat(C[0], C[1], D[2]) };
}`,
    python: `def attack(oracle) -> dict[str, bytes]:
    # the note's splicing: P = <a, a, z> and Q = <0, 0> share checksum 0 after two blocks
    a, z = fill(16, 1), fill(16, 2)
    C = blocks(oracle.encrypt(a + a + z))
    D = blocks(oracle.encrypt(bytes(32)))
    return {"ciphertext": C[0] + C[1] + D[2]}
`,
  },
  'dcm-v1-recover-x0': {
    title: 'A7 · DCM VARIANT 1: RECOVER x0, THEN TURN A DATA BLOCK INTO A CHECKSUM BLOCK',
    prediction: ONE,
    explanation: 'Encrypt ⟨0⟩ and ⟨0, 0⟩. Block 2 of the first is the checksum block E(x2) ⊕ x0; block 2 of the second is the data block E(x2) ⊕ x2. Their XOR is x0 ⊕ x2 = (1 + t²)·x0, and 1 + t² is invertible, so x0 = (x0 ⊕ x2)·(1 + t²)⁻¹. Now encrypt ⟨a, a⟩ and replace its second block E2 by E2 ⊕ x0 ⊕ x2: the note’s forgery ⟨E1, E2 ⊕ x0 ⊕ x2⟩ decrypts to the one-block message ⟨a⟩ with a valid checksum, because the second block now reads as a checksum block holding a. This attack does depend on f, which is why the code needs the field arithmetic.',
    js: `async function attack(oracle) {
  // x0 xor x2 from <0> and <0,0>; x0 = (x0 xor x2) * (1 + t^2)^-1
  const c = blocks(await oracle.encrypt(bytes(16)));
  const d = blocks(await oracle.encrypt(bytes(32)));
  const onePlusT2 = hex('00000000000000000000000000000005');
  const x0 = await oracle.gfMul(xor(c[1], d[1]), await oracle.gfInv(onePlusT2));
  const x2 = await oracle.mulT(await oracle.mulT(x0));
  // the note's forgery: <E1, E2 xor x0 xor x2> decrypts to <a>
  const a = bytes(16, 1);
  const e = blocks(await oracle.encrypt(concat(a, a)));
  return { ciphertext: concat(e[0], xor(e[1], x0, x2)) };
}`,
    python: `def attack(oracle) -> dict[str, bytes]:
    # x0 xor x2 from <0> and <0,0>; x0 = (x0 xor x2) * (1 + t^2)^-1
    c = blocks(oracle.encrypt(bytes(16)))
    d = blocks(oracle.encrypt(bytes(32)))
    one_plus_t2 = (5).to_bytes(16, "big")
    x0 = oracle.gfMul(xor(c[1], d[1]), oracle.gfInv(one_plus_t2))
    x2 = oracle.mulT(oracle.mulT(x0))
    # the note's forgery: <E1, E2 xor x0 xor x2> decrypts to <a>
    a = fill(16, 1)
    e = blocks(oracle.encrypt(a + a))
    return {"ciphertext": e[0] + xor(e[1], x0, x2)}
`,
  },
  'dcm-v2-forge': {
    title: 'A8 · DCM VARIANT 2: SHIFT A PACKET TO ANOTHER SEQUENCE NUMBER',
    prediction: 'Success probability at least 1/4 (the note’s sufficient condition gives 1/8).',
    explanation: 'With SEQ_P = 100…0 and SEQ_Q = 110…0 the headers differ, word by word, by c = ⟨010…0, 0, 110…0, 0⟩. When the additions x0 + H happen to act like XOR, y0_Q = y0_P ⊕ c and, f being linear, y_i_Q = y_i_P ⊕ fⁱ(c). Encrypt P = ⟨P1, P2⟩ under SEQ_P and Q = ⟨Q1, Q2⟩ under SEQ_Q with Q1 ⊕ Q2 = P1 ⊕ P2 ⊕ f(c) ⊕ f²(c). The forgery ⟨C1 ⊕ f(c), C2 ⊕ f²(c), D3⟩ under SEQ_Q decrypts to ⟨P1 ⊕ f(c), P2 ⊕ f²(c)⟩ and its checksum matches D3. The note gives a sufficient three-bit condition and therefore a 1/8 lower bound. Under this lab’s exact 32-bit-word construction, discarding the carry out of bit 31 removes one of those restrictions, so the alignment event has probability exactly 1/4. That proves the attack succeeds with probability at least 1/4; it does not rule out additional success outside the alignment event. Note for instructors: 1/4 belongs to the note’s sequence numbers. With SEQ_P = 000…0 and SEQ_Q = 100…0 (0 and 0x80000000) the headers differ only in bit 31 of two words, where the carry is always discarded, so adding is the same as XOR and c = ⟨100…0, 0, 100…0, 0⟩. The same attack then wins every game, so expect some students to report 100%.',
    js: `async function attack(oracle) {
  // the note's sequence numbers and c = H_Q - H_P, word by word
  const SEQ_P = 0x80000000, SEQ_Q = 0xc0000000;
  const c = hex('40000000' + '00000000' + 'c0000000' + '00000000');
  const fc = await oracle.mulT(c);
  const f2c = await oracle.mulT(fc);
  const P1 = bytes(16, 1), P2 = bytes(16, 2);
  const C = blocks(await oracle.encrypt(SEQ_P, concat(P1, P2)));
  const Q1 = P1;
  const Q2 = xor(P1, P2, fc, f2c, Q1);
  const D = blocks(await oracle.encrypt(SEQ_Q, concat(Q1, Q2)));
  return { seq: SEQ_Q, ciphertext: concat(xor(C[0], fc), xor(C[1], f2c), D[2]) };
}`,
    python: `def attack(oracle) -> dict[str, int | bytes]:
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
`,
  },
};

export const ORIGINAL_PYTHON_STARTER = `def attack(oracle) -> dict[str, bytes]:
    message = bytes(16)
    # You can ask: tag = oracle.tag(message)
    # Return a valid tag for a message you never asked the oracle to tag.
    import secrets
    tag = secrets.token_bytes(16)
    return {"message": message, "tag": tag}
`;

export const EXTENSION_ATTACK_PYTHON = `def attack(oracle) -> dict[str, bytes]:
    message = bytes(16)
    tag = oracle.tag(message)
    forged = message + xor(message, tag)
    return {"message": forged, "tag": tag}
`;
