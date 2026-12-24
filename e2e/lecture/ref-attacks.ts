/**
 * Reference attacks for the lecture-note exercises (M1–M6, A1–A8).
 *
 * Since December 2026 the worked solutions ship in the page on purpose
 * (src/challenge/lecture/solutions.ts; Prof. Hoang: "revealing solutions is
 * fine"), so this file reads them from there. What stays here is each
 * exercise's STATED success probability, copied from its worked solution, never
 * computed from the attack.
 */
import { LECTURE_SOLUTIONS } from '../../src/challenge/lecture/solutions';

export interface RefCase {
  readonly id: string;
  readonly ref: string;
  readonly kind: 'forgery' | 'ciphertext-forgery';
  readonly stated: number;
  readonly statedText: string;
  readonly claim: 'exact' | 'lower-bound';
  readonly attack: string;
  readonly pythonAttack: string;
  /** A do-nothing program that submits random bytes: should measure about 0. */
  readonly nullAttack: string;
  readonly pythonNullAttack: string;
}

const randomTag = (messageBytes: number, tagBytes: number): [string, string] => [`async function attack(oracle) {
  // never queries, submits random bytes
  return { message: crypto.getRandomValues(new Uint8Array(${messageBytes})), tag: crypto.getRandomValues(new Uint8Array(${tagBytes})) };
}`, `import secrets

def attack(oracle) -> dict[str, bytes]:
    # never queries, submits random bytes
    return {"message": secrets.token_bytes(${messageBytes}), "tag": secrets.token_bytes(${tagBytes})}
`];
const randomCiphertext = (length: number): [string, string] => [`async function attack(oracle) {
  // never queries, submits random bytes
  return { ciphertext: crypto.getRandomValues(new Uint8Array(${length})) };
}`, `import secrets

def attack(oracle) -> dict[str, bytes]:
    # never queries, submits random bytes
    return {"ciphertext": secrets.token_bytes(${length})}
`];
const randomPacket: [string, string] = [`async function attack(oracle) {
  // never queries, submits random bytes under sequence number 1
  return { seq: 1, ciphertext: crypto.getRandomValues(new Uint8Array(48)) };
}`, `import secrets

def attack(oracle) -> dict[str, int | bytes]:
    # never queries, submits random bytes under sequence number 1
    return {"seq": 1, "ciphertext": secrets.token_bytes(48)}
`];

const rows: readonly [string, string, RefCase['kind'], number, string, RefCase['claim'], [string, string]][] = [
  ['xor-mac', 'M1', 'forgery', 1, '1', 'exact', randomTag(32, 16)],
  ['cbc-mac-variable', 'M2', 'forgery', 1, '1', 'exact', randomTag(32, 16)],
  ['ecbc-same-key', 'M3', 'forgery', 1, '1', 'exact', randomTag(48, 16)],
  ['cbc-mac-count-appended', 'M4', 'forgery', 1, '1', 'exact', randomTag(48, 16)],
  ['ecbc-zero-padding', 'M5', 'forgery', 1, '1', 'exact', randomTag(32, 16)],
  ['secret-prefix-sha256', 'M6', 'forgery', 1, '1', 'exact', randomTag(32, 32)],
  ['cbc-zero-block', 'A1', 'ciphertext-forgery', 1, '1', 'exact', randomCiphertext(48)],
  ['cbc-hash-redundancy', 'A2', 'ciphertext-forgery', 1, '1', 'exact', randomCiphertext(48)],
  ['dual-counter-warmup', 'A3', 'ciphertext-forgery', 1, '1', 'exact', randomCiphertext(64)],
  ['etm-same-key', 'A4', 'ciphertext-forgery', 1, 'at least 1 − 2^-128', 'lower-bound', randomCiphertext(80)],
  ['etm-iv-unauthenticated', 'A5', 'ciphertext-forgery', 1, '1', 'exact', randomCiphertext(80)],
  ['dcm-v1-splice', 'A6', 'ciphertext-forgery', 1, '1', 'exact', randomCiphertext(48)],
  ['dcm-v1-recover-x0', 'A7', 'ciphertext-forgery', 1, '1', 'exact', randomCiphertext(32)],
  ['dcm-v2-forge', 'A8', 'ciphertext-forgery', 0.25, 'at least 1/4', 'lower-bound', randomPacket],
];

export const REF_CASES: readonly RefCase[] = rows.map(([id, ref, kind, stated, statedText, claim, [nullAttack, pythonNullAttack]]) => ({
  id, ref, kind, stated, statedText, claim,
  attack: LECTURE_SOLUTIONS[id]!.js,
  pythonAttack: LECTURE_SOLUTIONS[id]!.python,
  nullAttack,
  pythonNullAttack,
}));
