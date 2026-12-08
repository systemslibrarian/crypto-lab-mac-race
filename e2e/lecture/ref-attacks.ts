/**
 * TEST-ONLY reference attacks for the lecture-note exercises (M1–M6, A1–A5).
 * Never imported by src/ outside *.test.ts; `e2e/lecture/lecture.spec.ts`
 * greps the built dist/ to prove none of this text ships.
 *
 * `stated` is copied from the exercise brief (success probability 1 for every
 * forgery here), not computed from this code.
 */
export interface RefCase {
  readonly id: string;
  readonly ref: string;
  readonly kind: 'forgery' | 'ciphertext-forgery';
  readonly stated: number;
  readonly statedText: string;
  readonly attack: string;
  /** A do-nothing program that submits random bytes: should measure about 0. */
  readonly nullAttack: string;
}

const randomTag = (messageBytes: number, tagBytes: number): string => `async function attack(oracle) {
  // REF-NULL-RANDOM: never queries, submits random bytes
  return { message: crypto.getRandomValues(new Uint8Array(${messageBytes})), tag: crypto.getRandomValues(new Uint8Array(${tagBytes})) };
}`;
const randomCiphertext = (length: number): string => `async function attack(oracle) {
  // REF-NULL-RANDOM: never queries, submits random bytes
  return { ciphertext: crypto.getRandomValues(new Uint8Array(${length})) };
}`;

export const REF_CASES: readonly RefCase[] = [
  {
    id: 'xor-mac', ref: 'M1', kind: 'forgery', stated: 1, statedText: '1',
    attack: `async function attack(oracle) {
  // REF-M1: E_K(B) xor E_K(B) = 0, so B||B has the all-zero tag
  return { message: bytes(32), tag: bytes(16) };
}`, nullAttack: randomTag(32, 16),
  },
  {
    id: 'cbc-mac-variable', ref: 'M2', kind: 'forgery', stated: 1, statedText: '1',
    attack: `async function attack(oracle) {
  // REF-M2: T = E(X); then X || (X xor T) chains back to E(X) = T
  const X = bytes(16, 7);
  const T = await oracle.tag(X);
  return { message: concat(X, xor(X, T)), tag: T };
}`, nullAttack: randomTag(32, 16),
  },
  {
    id: 'ecbc-same-key', ref: 'M3', kind: 'forgery', stated: 1, statedText: '1',
    attack: `async function attack(oracle) {
  // REF-M3: tag(M) = CBC(M || 0); M || 0 || (T xor M) runs E(M), T, E(M), then E gives T
  const M = bytes(16, 3);
  const T = await oracle.tag(M);
  return { message: concat(M, bytes(16), xor(T, M)), tag: T };
}`, nullAttack: randomTag(48, 16),
  },
  {
    id: 'cbc-mac-count-appended', ref: 'M4', kind: 'forgery', stated: 1, statedText: '1',
    attack: `async function attack(oracle) {
  // REF-M4: splice after the length block <1>
  const one = bytes(16); one[15] = 1;
  const a = bytes(16, 1), b = bytes(16, 2), c = bytes(16, 9);
  const Ta = await oracle.tag(a);
  const Tb = await oracle.tag(b);
  const T = await oracle.tag(concat(a, one, c));
  return { message: concat(b, one, xor(c, Ta, Tb)), tag: T };
}`, nullAttack: randomTag(48, 16),
  },
  {
    id: 'ecbc-zero-padding', ref: 'M5', kind: 'forgery', stated: 1, statedText: '1',
    attack: `async function attack(oracle) {
  // REF-M5: 15 zero bytes and 16 zero bytes pad to the same block
  const T = await oracle.tag(bytes(15));
  return { message: bytes(16), tag: T };
}`, nullAttack: randomTag(32, 16),
  },
  {
    id: 'secret-prefix-sha256', ref: 'M6', kind: 'forgery', stated: 1, statedText: '1',
    attack: `async function attack(oracle) {
  // REF-M6: length extension past the 16-byte key
  const x = hex('01');
  const T = await oracle.tag(x);
  const glue = await oracle.pad(16 + x.length);
  const suffix = hex('2661646d696e3d31');
  const tag = await oracle.resume(T, 16 + x.length + glue.length, suffix);
  return { message: concat(x, glue, suffix), tag };
}`, nullAttack: randomTag(32, 32),
  },
  {
    id: 'cbc-zero-block', ref: 'A1', kind: 'ciphertext-forgery', stated: 1, statedText: '1',
    attack: `async function attack(oracle) {
  // REF-A1: encrypt 0^n 0^n; C1 C2 C3 is a valid ciphertext of 0^n under IV C1
  const C = blocks(await oracle.encrypt(bytes(32)));
  return { ciphertext: concat(C[1], C[2], C[3]) };
}`, nullAttack: randomCiphertext(48),
  },
  {
    id: 'cbc-hash-redundancy', ref: 'A2', kind: 'ciphertext-forgery', stated: 1, statedText: '1',
    attack: `async function attack(oracle) {
  // REF-A2: encrypt A || h(A) and drop the last block
  const A = bytes(16, 5);
  const C = blocks(await oracle.encrypt(concat(A, await oracle.h(A))));
  return { ciphertext: concat(C[0], C[1], C[2]) };
}`, nullAttack: randomCiphertext(48),
  },
  {
    id: 'dual-counter-warmup', ref: 'A3', kind: 'ciphertext-forgery', stated: 1, statedText: '1',
    attack: `async function attack(oracle) {
  // REF-A3: encrypt A, B, A xor B; block 3 is then the checksum block of A, B
  const A = bytes(16, 1), B = bytes(16, 2);
  const C = blocks(await oracle.encrypt(concat(A, B, xor(A, B))));
  return { ciphertext: concat(C[0], C[1], C[2], C[3]) };
}`, nullAttack: randomCiphertext(64),
  },
  {
    id: 'etm-same-key', ref: 'A4', kind: 'ciphertext-forgery', stated: 1, statedText: '1',
    attack: `async function attack(oracle) {
  // REF-A4: with M = 0, the encryption hands out E on the MAC's own chain
  const [C0, C1, C2, C3] = blocks(await oracle.encrypt(bytes(48)));
  return { ciphertext: concat(C0, bytes(16), bytes(16), xor(C2, C3), C3) };
}`, nullAttack: randomCiphertext(80),
  },
  {
    id: 'etm-iv-unauthenticated', ref: 'A5', kind: 'ciphertext-forgery', stated: 1, statedText: '1',
    attack: `async function attack(oracle) {
  // REF-A5: change the unauthenticated IV
  const C = await oracle.encrypt(bytes(16));
  const forged = C.slice();
  forged[0] = forged[0] ^ 1;
  return { ciphertext: forged };
}`, nullAttack: randomCiphertext(80),
  },
];

export const REF_TOKENS: readonly string[] = [...REF_CASES.map((entry) => `REF-${entry.ref}`), 'REF-NULL-RANDOM'];
