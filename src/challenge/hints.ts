import type { StudentHints } from 'crypto-lab-hidden-bit/experiments';

/**
 * Three hints per Challenge exercise, by exercise id. The shared panel opens them
 * one at a time, above the worked solution, and only when the student asks.
 * `look` only points at something, `idea` names the property, and `outline` gives
 * the method in words. No hint is code.
 */
export const HINTS = {
  'xor-mac': {
    look: 'You may not ask for any tag, so you need a message whose tag you know without the key. What does XOR do to two equal values?',
    idea: 'E_K(B) ⊕ E_K(B) is zero for every key. So some messages have the same tag whatever the key is.',
    outline: 'Send a message made of one 16-byte block written twice, with a tag of sixteen zero bytes.',
  },
  'cbc-mac-variable': {
    look: 'After the first block, the chain value is the tag of that one-block message, and you can ask for it. What goes into the cipher for the second block?',
    idea: 'The second cipher input is T ⊕ M2, and you choose M2. So you can make that input any block you like, even one whose encryption you already know.',
    outline: 'Ask for the tag T of a one-block message X. Build the two-block message X ‖ (X ⊕ T). Its second cipher input is X again, so its tag is also T. Return that message with the tag T.',
  },
  'ecbc-same-key': {
    look: 'The last encryption uses the same key as the chain. Could it be just one more step of the chain?',
    idea: 'E_K(CBC_K(M)) is the same as CBC_K(M ‖ 0ⁿ). So the tag you get is also a chain value inside a longer message.',
    outline: 'Ask for the tag T of one block M. In the message M ‖ 0ⁿ ‖ Y, the chain value after the zero block is T. Choose Y = T ⊕ M, so that the next cipher input is M again. The last encryption then gives T, so return this message with the tag T.',
  },
  'cbc-mac-count-appended': {
    look: 'You may write a count block inside a message yourself. What is the chain value after a ‖ ⟨1⟩?',
    idea: 'The tag of a one-block message a is the chain value after a ‖ ⟨1⟩. If you know this value for two blocks a and b, you can swap one beginning for the other and repair the next block.',
    outline: 'Ask for Ta, the tag of a, and Tb, the tag of b. Then ask for T, the tag of a ‖ ⟨1⟩ ‖ c. Build b ‖ ⟨1⟩ ‖ (c ⊕ Ta ⊕ Tb). It has the same number of blocks, and from the third block on its chain is the same, so its tag is T.',
  },
  'ecbc-zero-padding': {
    look: 'What does the padding turn a message of 15 bytes into? Can a different message give the same padded block?',
    idea: 'Zero padding does not record where the message ended. A short message, and the same message with zero bytes added, can become the same block.',
    outline: 'Ask for the tag of fifteen zero bytes. A message of sixteen zero bytes needs no padding and is the same block, so it has the same tag. Return it with that tag.',
  },
  'secret-prefix-sha256': {
    look: 'A SHA-256 digest is the whole internal state after the last block. What could you do with that state?',
    idea: 'From T you can go on hashing without knowing K. You only need to know how many bytes came before, and the length of the key is public.',
    outline: 'Ask for the tag T of a short message x. Use oracle.pad to get the padding that SHA-256 added after the 16 key bytes and x. Choose a suffix, and use oracle.resume to go on hashing from T over it. Return x ‖ padding ‖ suffix with the new digest as the tag.',
  },
  'cbc-zero-block': {
    look: 'In CBC decryption, each block needs only the ciphertext block before it. What happens if you remove the first block of a ciphertext?',
    idea: 'The decryptor then uses C1 as the IV, and the blocks after it still decrypt to the same plaintext. The check looks only at the last block.',
    outline: 'Encrypt a message of two blocks. Remove C0 from the answer and return C1 ‖ C2 ‖ C3. It decrypts to a shorter message whose last block is still zero.',
  },
  'cbc-hash-redundancy': {
    look: 'Which part of the check can you compute yourself, without the key?',
    idea: 'The hash has no key. So you can choose a message that already ends in the hash of the part before it.',
    outline: 'Take any block A and encrypt A ‖ h(A). Remove the last block of the ciphertext. What is left decrypts to A ‖ h(A), and the decryptor accepts it as the message A.',
  },
  'dual-counter-warmup': {
    look: 'The checksum block is encrypted in the same way as a data block, one position later. When does a data block look like a checksum block?',
    idea: 'A data block at position 3 that holds M1 ⊕ M2 is exactly the checksum block of the two-block message M1 ‖ M2.',
    outline: 'Encrypt A ‖ B ‖ (A ⊕ B) for two blocks A and B. Keep X0, C1, C2 and C3, and remove the last block. The result decrypts to A ‖ B with a correct checksum.',
  },
  'etm-same-key': {
    look: 'The encryption and the MAC use the same E_K. What does the ciphertext tell you about values inside the MAC?',
    idea: 'Encrypt three blocks of zeros. Then C1 = E_K(C0), C2 = E_K(C1) and C3 = E_K(C2). So you know three steps of a MAC chain.',
    outline: 'For C0 ‖ 0ⁿ ‖ 0ⁿ, the MAC chain goes through C1, C2 and C3. Choose the fourth block as C2 ⊕ C3, so that the next cipher input is C2 and the tag is C3. Return C0 ‖ 0ⁿ ‖ 0ⁿ ‖ (C2 ⊕ C3) ‖ C3.',
  },
  'etm-iv-unauthenticated': {
    look: 'List everything that the decryptor uses. Does the MAC cover all of it?',
    idea: 'The IV C0 is not in the MAC. If you change it, the tag is still correct.',
    outline: 'Encrypt any message. Change one bit in the first 16 bytes of the answer, leave everything else as it is, and return it.',
  },
  'dcm-v1-splice': {
    look: 'x0 is the same for every message under one key. What does the last block of a ciphertext depend on?',
    idea: 'It depends only on the checksum and on the number of blocks. So two messages of the same length with the same checksum have the same last block.',
    outline: 'Encrypt ⟨a, a, z⟩ and ⟨0ⁿ, 0ⁿ⟩. The first two blocks of the first message XOR to zero, and so do the two blocks of the second. Take C1 and C2 from the first answer, and the last block of the second. Together they decrypt to ⟨a, a⟩ with a correct checksum.',
  },
  'dcm-v1-recover-x0': {
    look: 'Encrypt one block of zeros, and then two blocks of zeros. Write down what the second ciphertext block is in each answer. Which parts are the same?',
    idea: 'One is E(x2) ⊕ x0, and the other is E(x2) ⊕ x2. Their XOR is x0 ⊕ x2, which is (1 + t²)·x0, and you can divide by 1 + t².',
    outline: 'Multiply that XOR by the inverse of 1 + t², which is the block 00…05, with oracle.gfInv and oracle.gfMul. This gives x0. Use oracle.mulT twice to get x2. Encrypt ⟨a, a⟩, and XOR its second ciphertext block with x0 ⊕ x2. The first block and this changed block decrypt to ⟨a⟩ with a correct checksum.',
  },
  'dcm-v2-forge': {
    look: 'SEQ and SPI are public, so you know how the two headers differ. Follow that difference through y0, y1 and y2.',
    idea: 'f is linear, so a difference c in y0 becomes f(c) in y1 and f(f(c)) in y2. XOR these into the ciphertext blocks, and a packet moves from one sequence number to the other. With the card’s sequence numbers, the addition acts like XOR only some of the time, so this does not win every game.',
    outline: 'Use the card’s two sequence numbers and its c. Encrypt P1 ‖ P2 under the first number, and Q1 ‖ Q2 under the second, with Q1 ⊕ Q2 = P1 ⊕ P2 ⊕ f(c) ⊕ f(f(c)). Return C1 ⊕ f(c), C2 ⊕ f(f(c)) and the last block of the second packet, under the second number. Expect to win about one game in four.',
  },
  'raw': {
    look: 'After the first block, the chain value is the tag of that one-block message, and you can ask for it. What goes into the cipher for the second block?',
    idea: 'The second cipher input is T ⊕ M2, and you choose M2. So you can make that input any block you like, even one whose encryption you already know.',
    outline: 'Ask for the tag T of a one-block message X. Build the two-block message X ‖ (X ⊕ T). Its second cipher input is X again, so its tag is also T. Return that message with the tag T.',
  },
  'cmac': {
    look: 'Try your raw CBC-MAC forgery here. What does CMAC change just before the last cipher call?',
    idea: 'CMAC XORs a secret subkey into the last block. So the tag of a one-block message is no longer a chain value that you can use inside a longer message.',
    outline: 'There is no known forgery here within this budget. Run the raw CBC-MAC program and see that it loses, and say which step of its argument fails. A run with no wins is not a proof that CMAC is secure.',
  },
} as const satisfies Readonly<Record<string, StudentHints>>;
