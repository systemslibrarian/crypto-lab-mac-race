import {
  createBudgetedGame, readBytes, readRecord,
  type KitMethod, type StudentExercise, type StudentExerciseCard, type StudentGame,
} from 'crypto-lab-hidden-bit/experiments';
import { dcmFreshDecrypt, dcmFreshEncrypt, dcmV1Decrypt, dcmV1Encrypt, dcmV2Decrypt, dcmV2Encrypt, dcmHeader, gfInv, gfMul, mulT } from 'crypto-lab-hidden-bit/dcm';
import { dcmDiagram } from 'crypto-lab-hidden-bit/dcm-diagram';
import { LECTURE_CREDIT } from './credit';
import * as D from './diagrams';
import { HINTS } from '../hints';
import {
  addCounter, blocks, cbcDecrypt, cbcEncrypt, cmac, concat, countBlock, E, equalTag, hmacSha256, N,
  randomBytes, rawCbcMac, sha256, sha256Pad, sha256Resume, toHex, xor,
} from './primitives';
import { withReading } from './reading';
import { LECTURE_SOLUTIONS } from './solutions';

/**
 * Lecture-note exercises for MAC Race: message forgery (M1–M6) and ciphertext
 * forgery (A1–A8: A3 is the Dual Counter warm-up, A6–A8 the full Dual
 * Counter Mode of Donescu, Gligor and Wagner's 2001 note).
 *
 * `weak` is what the page ships. `sound` swaps in a sound construction behind
 * the same oracle interface, so tests can show the same reference attack
 * measures about zero: CMAC for M1–M5, HMAC-SHA256 for M6, and Encrypt-then-MAC
 * with an independent HMAC-SHA256 key over IV ‖ ciphertext for A1–A5. Nothing
 * in the page can select `sound`. The worked solutions (solutions.ts) ship in
 * the page on purpose, behind "Show solution" (Prof. Hoang, 10 Dec 2026).
 */
export type LectureVariant = 'weak' | 'sound';
export interface MessageForgery { readonly message: Uint8Array; readonly tag: Uint8Array }
export interface CiphertextForgery { readonly ciphertext: Uint8Array }
export interface PacketForgery { readonly seq: number; readonly ciphertext: Uint8Array }
export type LectureAnswer = MessageForgery | CiphertextForgery | PacketForgery;

const HELPERS = 'Helpers in scope: hex, bytes, xor, blocks, concat, equal, complement.';
const ZERO = new Uint8Array(N);
const D_K = async (key: Uint8Array, block: Uint8Array): Promise<Uint8Array> => cbcDecrypt(key, ZERO, block);

type Rule = Parameters<typeof readBytes>[2];
const WHOLE_BLOCKS: Rule = { multipleOf: N, min: N, max: 8 * N };

// ─── message-forgery games ─────────────────────────────────────────────────

interface Mac {
  readonly tag: (message: Uint8Array) => Promise<Uint8Array>;
  readonly tagLength: number;
  readonly messageRule: Rule;
  readonly extra?: Record<string, KitMethod>;
}

function forgeryGame(budget: number, mac: Mac): StudentGame<MessageForgery> {
  const methods: Record<string, KitMethod> = {
    tag: { counted: true, run: (argument) => mac.tag(readBytes(argument, 'oracle.tag(message)', mac.messageRule)) },
    ...mac.extra,
  };
  return createBudgetedGame<MessageForgery>({
    methods,
    budget,
    parseResult: (raw) => {
      const record = readRecord(raw, ['message', 'tag']);
      return { message: readBytes(record.message, 'message', mac.messageRule), tag: readBytes(record.tag, 'tag', { exact: mac.tagLength }) };
    },
    judge: async ({ message, tag }, log) => {
      // Freshness is byte equality with every message the tag oracle saw, however it was sent
      // (a Python list arrives as an array of numbers; the log keeps the argument as sent).
      const fresh = !log.some((entry) => entry.method === 'tag' && equalTag(readBytes(entry.input, 'message', mac.messageRule), message));
      const accepted = fresh ? equalTag(await mac.tag(message), tag) : false;
      const won = fresh && accepted;
      return {
        won,
        title: won ? 'FRESH FORGERY ACCEPTED' : !fresh ? 'REPLAY DOES NOT WIN' : 'FORGERY REJECTED',
        detail: !fresh
          ? 'This exact message was submitted to the tag oracle. A valid tag on a queried message is not a forgery.'
          : accepted
            ? `The message was never tagged in this game, and the private verifier accepted the tag. Message: ${toHex(message)}.`
            : `The message was never tagged in this game, but the private verifier rejected the tag. Message: ${toHex(message)}.`,
        record: { message: message.slice(), tag: tag.slice(), fresh, accepted, won },
      };
    },
  });
}

async function cbcMac(key: Uint8Array, message: Uint8Array): Promise<Uint8Array> { return rawCbcMac(key, message); }

function zeroPad(message: Uint8Array): Uint8Array {
  if (message.length % N === 0) return message;
  return concat(message, new Uint8Array(N - (message.length % N)));
}

// ─── ciphertext-forgery games ──────────────────────────────────────────────

interface Scheme {
  readonly encrypt: (message: Uint8Array) => Promise<Uint8Array>;
  /** Returns true when decryption accepts (does not return ⊥). */
  readonly accepts: (ciphertext: Uint8Array) => Promise<boolean>;
  readonly messageRule: Rule;
  readonly extra?: Record<string, KitMethod>;
}

function ciphertextGame(budget: number, scheme: Scheme, publicLimit?: number): StudentGame<CiphertextForgery> {
  return createBudgetedGame<CiphertextForgery>({
    methods: {
      encrypt: { counted: true, run: (argument) => scheme.encrypt(readBytes(argument, 'oracle.encrypt(M)', scheme.messageRule)) },
      ...scheme.extra,
    },
    budget,
    publicLimit,
    parseResult: (raw) => ({ ciphertext: readBytes(readRecord(raw, ['ciphertext']).ciphertext, 'ciphertext', { min: N, max: 12 * N }) }),
    judge: async ({ ciphertext }, log) => {
      const fresh = !log.some((entry) => entry.method === 'encrypt' && entry.output instanceof Uint8Array && equalTag(entry.output, ciphertext));
      let accepted = false;
      if (fresh) {
        try { accepted = await scheme.accepts(ciphertext); } catch { accepted = false; }
      }
      const won = fresh && accepted;
      return {
        won,
        title: won ? 'FORGED CIPHERTEXT ACCEPTED' : !fresh ? 'REPLAYED CIPHERTEXT DOES NOT WIN' : 'DECRYPTION REJECTED',
        detail: !fresh
          ? 'This exact ciphertext was returned by the encryption oracle. Submitting it again is not a forgery.'
          : accepted
            ? `The encryption oracle never returned this ciphertext, and decryption accepted it. Ciphertext: ${toHex(ciphertext)}.`
            : `The encryption oracle never returned this ciphertext, and decryption rejected it (⊥). Ciphertext: ${toHex(ciphertext)}.`,
        record: { ciphertext: ciphertext.slice(), fresh, accepted, won },
      };
    },
  });
}

/** The sound control for A1–A5: CBC under K1, then HMAC-SHA256 under an independent K2 over IV ‖ ciphertext. */
function encryptThenMac(messageRule: Rule): Scheme {
  const k1 = randomBytes(N);
  const k2 = randomBytes(32);
  return {
    messageRule,
    encrypt: async (message) => {
      const iv = randomBytes(N);
      const body = concat(iv, await cbcEncrypt(k1, iv, message));
      return concat(body, await hmacSha256(k2, body));
    },
    accepts: async (ciphertext) => {
      if (ciphertext.length < 2 * N + 32 || (ciphertext.length - 32) % N) return false;
      const body = ciphertext.slice(0, -32);
      if (!equalTag(await hmacSha256(k2, body), ciphertext.slice(-32))) return false;
      await cbcDecrypt(k1, body.slice(0, N), body.slice(N));
      return true;
    },
  };
}

/** CBC with a redundancy block appended before encryption; decryption checks it. */
function redundancyScheme(redundancy: (body: Uint8Array) => Promise<Uint8Array>, messageRule: Rule, extra?: Record<string, KitMethod>): Scheme {
  const key = randomBytes(N);
  return {
    messageRule,
    extra,
    encrypt: async (message) => {
      const iv = randomBytes(N);
      return concat(iv, await cbcEncrypt(key, iv, concat(message, await redundancy(message))));
    },
    accepts: async (ciphertext) => {
      if (ciphertext.length < 3 * N || ciphertext.length % N) return false;
      const plain = await cbcDecrypt(key, ciphertext.slice(0, N), ciphertext.slice(N));
      return equalTag(plain.slice(-N), await redundancy(plain.slice(0, -N)));
    },
  };
}

const truncatedSha = async (message: Uint8Array): Promise<Uint8Array> => (await sha256(message)).slice(0, N);

function dualCounterWarmUp(): Scheme {
  const key = randomBytes(N);
  const whitenKey = randomBytes(N);
  const xs = async (x0: Uint8Array, count: number): Promise<Uint8Array[]> => Promise.all(Array.from({ length: count }, (_, i) => E(whitenKey, addCounter(x0, i + 1))));
  return {
    messageRule: { multipleOf: N, min: N, max: 6 * N },
    encrypt: async (message) => {
      const m = blocks(message);
      const x0 = randomBytes(N);
      const x = await xs(x0, m.length + 1);
      const sigma = xor(...m);
      const out = [x0];
      for (const [i, block] of [...m, sigma].entries()) out.push(xor(await E(key, xor(block, x[i]!)), x[i]!));
      return concat(...out);
    },
    accepts: async (ciphertext) => {
      if (ciphertext.length < 3 * N || ciphertext.length % N) return false;
      const [x0, ...c] = blocks(ciphertext);
      const x = await xs(x0!, c.length);
      const plain: Uint8Array[] = [];
      for (const [i, block] of c.entries()) plain.push(xor(await D_K(key, xor(block, x[i]!)), x[i]!));
      const checksum = plain.pop()!;
      return equalTag(checksum, xor(...plain));
    },
  };
}

function sameKeyEtM(): Scheme {
  const key = randomBytes(N);
  return {
    messageRule: { exact: 3 * N },
    encrypt: async (message) => {
      const iv = randomBytes(N);
      const body = concat(iv, await cbcEncrypt(key, iv, message));
      return concat(body, await cbcMac(key, body));
    },
    accepts: async (ciphertext) => {
      if (ciphertext.length !== 5 * N) return false;
      const body = ciphertext.slice(0, 4 * N);
      if (!equalTag(await cbcMac(key, body), ciphertext.slice(4 * N))) return false;
      await cbcDecrypt(key, body.slice(0, N), body.slice(N));
      return true;
    },
  };
}

function ivOmittedEtM(): Scheme {
  const k1 = randomBytes(N);
  const k2 = randomBytes(32);
  return {
    messageRule: { multipleOf: N, min: N, max: 6 * N },
    encrypt: async (message) => {
      const iv = randomBytes(N);
      const body = await cbcEncrypt(k1, iv, message);
      return concat(iv, body, await hmacSha256(k2, body));
    },
    accepts: async (ciphertext) => {
      if (ciphertext.length < 2 * N + 32 || (ciphertext.length - 32) % N) return false;
      const body = ciphertext.slice(N, -32);
      if (!equalTag(await hmacSha256(k2, body), ciphertext.slice(-32))) return false;
      await cbcDecrypt(k1, ciphertext.slice(0, N), body);
      return true;
    },
  };
}

// ─── Dual Counter Mode (A6–A8) ─────────────────────────────────────────────

/** The public Security Parameter Index in the Variant 2 exercise. */
export const DCM_SPI = 0x00001001;
const DCM_RULE: Rule = { multipleOf: N, min: N, max: 6 * N };
const dcmCipher = (key: Uint8Array) => ({ encryptBlock: (b: Uint8Array) => E(key, b), decryptBlock: (b: Uint8Array) => D_K(key, b) });

/** Free public GF(2^128) tools: no secret, no budget. */
const GF_TOOLS: Record<string, KitMethod> = {
  mulT: { counted: false, run: (argument) => mulT(readBytes(argument, 'oracle.mulT(x)', { exact: N })) },
  gfMul: { counted: false, run: (argument) => {
    if (!Array.isArray(argument) || argument.length !== 2) throw new Error('oracle.gfMul needs two blocks: call oracle.gfMul(a, b).');
    return gfMul(readBytes(argument[0], 'a', { exact: N }), readBytes(argument[1], 'b', { exact: N }));
  } },
  gfInv: { counted: false, run: (argument) => gfInv(readBytes(argument, 'oracle.gfInv(a)', { exact: N })) },
};

/** The sound control for A6–A8: a fresh secret x0 = E_K′(N) per message, N sent first (the note's repair). */
function dcmFreshScheme(extra?: Record<string, KitMethod>): Scheme {
  const key = randomBytes(N);
  const originKey = randomBytes(N);
  const fresh = { ...dcmCipher(key), originCipher: (b: Uint8Array) => E(originKey, b), nonce: () => randomBytes(N) };
  return {
    messageRule: DCM_RULE,
    extra,
    encrypt: (message) => dcmFreshEncrypt(fresh, message),
    accepts: async (ciphertext) => ciphertext.length % N === 0 && ciphertext.length >= 3 * N && (await dcmFreshDecrypt(fresh, ciphertext)) !== null,
  };
}

function dcmV1Scheme(extra?: Record<string, KitMethod>): Scheme {
  const key = { ...dcmCipher(randomBytes(N)), x0: randomBytes(N) };
  return {
    messageRule: DCM_RULE,
    extra,
    encrypt: (message) => dcmV1Encrypt(key, message),
    accepts: async (ciphertext) => ciphertext.length % N === 0 && ciphertext.length >= 2 * N && (await dcmV1Decrypt(key, ciphertext)) !== null,
  };
}

/**
 * A8's game: oracle.encrypt(seq, M) under a 32-bit sequence number, each used
 * once; the answer is { seq, ciphertext }. It wins if decryption under seq
 * accepts and the oracle never returned that ciphertext for that seq.
 */
function packetGame(budget: number, variant: LectureVariant): StudentGame<PacketForgery> {
  const key = { ...dcmCipher(randomBytes(N)), x0: randomBytes(N), spi: DCM_SPI };
  const originKey = randomBytes(N);
  const fresh = { ...dcmCipher(randomBytes(N)), originCipher: (b: Uint8Array) => E(originKey, b), nonce: () => randomBytes(N) };
  const used = new Set<number>();
  const readSeq = (value: unknown): number => {
    if (typeof value !== 'number' || !Number.isInteger(value) || value < 0 || value > 0xffffffff) throw new Error('seq must be a whole number from 0 to 4,294,967,295 (a 32-bit sequence number).');
    return value;
  };
  const encrypt = (seq: number, message: Uint8Array): Promise<Uint8Array> => (variant === 'weak' ? dcmV2Encrypt(key, seq, message) : dcmFreshEncrypt(fresh, message, dcmHeader(seq, DCM_SPI)));
  const accepts = async (seq: number, ciphertext: Uint8Array): Promise<boolean> => {
    if (ciphertext.length % N !== 0) return false;
    try {
      return variant === 'weak'
        ? ciphertext.length >= 2 * N && (await dcmV2Decrypt(key, seq, ciphertext)) !== null
        : ciphertext.length >= 3 * N && (await dcmFreshDecrypt(fresh, ciphertext, dcmHeader(seq, DCM_SPI))) !== null;
    } catch { return false; }
  };
  return createBudgetedGame<PacketForgery>({
    methods: {
      encrypt: { counted: true, run: async (argument) => {
        if (!Array.isArray(argument) || argument.length !== 2) throw new Error('oracle.encrypt needs a sequence number and a message: call oracle.encrypt(seq, M).');
        const seq = readSeq(argument[0]);
        if (used.has(seq)) throw new Error(`Rejected: sequence number ${seq} was already used. A sender never reuses SEQ within a key.`);
        used.add(seq);
        return encrypt(seq, readBytes(argument[1], 'M', DCM_RULE));
      } },
      ...GF_TOOLS,
    },
    budget,
    publicLimit: 64,
    parseResult: (raw) => {
      const record = readRecord(raw, ['seq', 'ciphertext']);
      return { seq: readSeq(record.seq), ciphertext: readBytes(record.ciphertext, 'ciphertext', { min: N, max: 12 * N }) };
    },
    judge: async ({ seq, ciphertext }, log) => {
      const fresh = !log.some((entry) => entry.method === 'encrypt' && Array.isArray(entry.input) && entry.input[0] === seq && entry.output instanceof Uint8Array && equalTag(entry.output, ciphertext));
      const accepted = fresh ? await accepts(seq, ciphertext) : false;
      const won = fresh && accepted;
      return {
        won,
        title: won ? 'FORGED PACKET ACCEPTED' : !fresh ? 'REPLAYED PACKET DOES NOT WIN' : 'DECRYPTION REJECTED',
        detail: !fresh
          ? `The encryption oracle returned this exact ciphertext for sequence number ${seq}. Submitting it again is not a forgery.`
          : accepted
            ? `Decryption under sequence number ${seq} accepted a ciphertext the oracle never returned for it. Ciphertext: ${toHex(ciphertext)}.`
            : `Decryption under sequence number ${seq} rejected the ciphertext (⊥). Ciphertext: ${toHex(ciphertext)}.`,
        record: { seq, ciphertext: ciphertext.slice(), fresh, accepted, won },
      };
    },
  });
}

// ─── starters and cards ────────────────────────────────────────────────────

const forgeryStarter = (calls: number, tagBytes: number, note: string): string => `async function attack(oracle) {
  // ${note}
  // You may call oracle.tag at most ${calls} time${calls === 1 ? '' : 's'}${calls === 0 ? ' (no tag queries at all)' : ''}.
  // ${HELPERS}
  const message = concat(bytes(16, 1), bytes(16, 2)); // the message you will submit; it must be new
  // const t = await oracle.tag(bytes(16));
  // TODO: compute a tag the verifier will accept for your new message.
  const tag = bytes(${tagBytes});
  return { message, tag };
}`;

const ciphertextStarter = (note: string): string => `async function attack(oracle) {
  // ${note}
  // You may call oracle.encrypt once.
  // ${HELPERS}
  const M = bytes(32);              // whole 16-byte blocks
  // const C = await oracle.encrypt(M);
  // const parts = blocks(C);
  // TODO: build a ciphertext that the encryption oracle never returned but that decrypts.
  const ciphertext = bytes(48);
  return { ciphertext };
}`;

const PY_HELPERS = 'Helpers in scope: xor, blocks, concat, equal, complement, fill.';

const pyForgeryStarter = (calls: number, tagBytes: number, note: string): string => `def attack(oracle) -> dict[str, bytes]:
    # ${note}
    # You may call oracle.tag at most ${calls} time${calls === 1 ? '' : 's'}${calls === 0 ? ' (no tag queries at all)' : ''}.
    # ${PY_HELPERS}
    message = fill(16, 1) + fill(16, 2)  # the message you will submit; it must be new
    # t = oracle.tag(bytes(16))
    # TODO: compute a tag the verifier will accept for your new message.
    tag = bytes(${tagBytes})
    return {"message": message, "tag": tag}
`;

const pyCiphertextStarter = (note: string, calls = 1): string => `def attack(oracle) -> dict[str, bytes]:
    # ${note}
    # You may call oracle.encrypt ${calls === 1 ? 'once' : `at most ${calls} times`}.
    # ${PY_HELPERS}
    M = bytes(32)  # whole 16-byte blocks
    # C = oracle.encrypt(M)
    # parts = blocks(C)
    # TODO: build a ciphertext that the encryption oracle never returned but that decrypts.
    ciphertext = bytes(48)
    return {"ciphertext": ciphertext}
`;

const ciphertextStarterN = (note: string, calls: number): string => `async function attack(oracle) {
  // ${note}
  // You may call oracle.encrypt at most ${calls} times.
  // ${HELPERS}
  const M = bytes(32);              // whole 16-byte blocks
  // const C = await oracle.encrypt(M);
  // const parts = blocks(C);
  // TODO: build a ciphertext that the encryption oracle never returned but that decrypts.
  const ciphertext = bytes(48);
  return { ciphertext };
}`;

const card = (fields: Omit<StudentExerciseCard, 'credit'>): StudentExerciseCard => ({ ...fields, credit: LECTURE_CREDIT });
const forgeryGameText = 'Message-forgery game (UF-CMA). A fresh secret key starts each game. Query oracle.tag within the budget, then return { message, tag }. You win if the private verifier accepts and the message was never sent to oracle.tag.';
const ciphertextGameText = 'Ciphertext-forgery game (INT-CTXT). A fresh secret key starts each game. Query oracle.encrypt within the budget, then return { ciphertext }. You win if decryption accepts it (does not return ⊥) and oracle.encrypt never returned that exact ciphertext.';
const target = 'What fraction of games will your program win within the budget? Write your prediction down before you run.';
const ciphertextTarget = 'In what fraction of games will decryption accept your forged ciphertext? Write your prediction down before you run.';
const M_GROUP = 'Lecture notes · forge a MAC';
const A_GROUP = 'Lecture notes · forge a ciphertext';

interface LectureDefinition {
  readonly id: string;
  readonly ref: string;
  readonly label: string;
  readonly group: string;
  readonly metric: StudentExercise<LectureAnswer>['metric'];
  readonly description: string;
  readonly inputHint: string;
  readonly apiHint: string;
  readonly card: StudentExerciseCard;
  readonly starter: string;
  readonly pythonStarter: string;
  readonly create: (variant: LectureVariant) => StudentGame<MessageForgery> | StudentGame<CiphertextForgery> | StudentGame<PacketForgery>;
}

const tagApi = (extra = ''): string => `async function attack(oracle) returns { message, tag }. Call await oracle.tag(message)${extra}. The submitted message must never have been tagged.`;
const encApi = (extra = ''): string => `async function attack(oracle) returns { ciphertext }. Call await oracle.encrypt(M) with whole 16-byte blocks${extra}. Split answers with blocks(C).`;

const PYTHON_API: Readonly<Record<string, string>> = {
  'xor-mac': 'def attack(oracle) -> dict[str, bytes] returns exactly {"message": message, "tag": tag}. Messages are 16–128 bytes in whole 16-byte blocks; tags are 16 bytes; oracle.tag allows 0 calls.',
  'cbc-mac-variable': 'def attack(oracle) -> dict[str, bytes] returns exactly {"message": message, "tag": tag}. oracle.tag(message) accepts 16–128 bytes in whole 16-byte blocks and returns 16 bytes; budget 1.',
  'ecbc-same-key': 'def attack(oracle) -> dict[str, bytes] returns exactly {"message": message, "tag": tag}. oracle.tag(message) accepts 16–128 bytes in whole 16-byte blocks and returns 16 bytes; budget 1.',
  'cbc-mac-count-appended': 'def attack(oracle) -> dict[str, bytes] returns exactly {"message": message, "tag": tag}. oracle.tag(message) accepts 16–128 bytes in whole 16-byte blocks and returns 16 bytes; budget 3.',
  'ecbc-zero-padding': 'def attack(oracle) -> dict[str, bytes] returns exactly {"message": message, "tag": tag}. oracle.tag(message) accepts 1–128 bytes and returns 16 bytes; budget 1.',
  'secret-prefix-sha256': 'def attack(oracle) -> dict[str, bytes] returns exactly {"message": message, "tag": tag}. oracle.tag(message) accepts 0–256 bytes and returns 32 bytes; budget 1. oracle.pad(n) and oracle.resume(digest, processed_bytes, suffix) are free public helpers.',
  'cbc-zero-block': 'def attack(oracle) -> dict[str, bytes] returns exactly {"ciphertext": ciphertext}. oracle.encrypt(message) accepts 16–96 bytes in whole 16-byte blocks; budget 1.',
  'cbc-hash-redundancy': 'def attack(oracle) -> dict[str, bytes] returns exactly {"ciphertext": ciphertext}. oracle.encrypt(message) accepts 16–96 bytes in whole 16-byte blocks; budget 1. oracle.h(message) is a free public helper.',
  'dual-counter-warmup': 'def attack(oracle) -> dict[str, bytes] returns exactly {"ciphertext": ciphertext}. oracle.encrypt(message) accepts 16–96 bytes in whole 16-byte blocks; budget 1.',
  'etm-same-key': 'def attack(oracle) -> dict[str, bytes] returns exactly {"ciphertext": ciphertext}. oracle.encrypt(message) requires exactly 48 bytes; budget 1.',
  'etm-iv-unauthenticated': 'def attack(oracle) -> dict[str, bytes] returns exactly {"ciphertext": ciphertext}. oracle.encrypt(message) accepts 16–96 bytes in whole 16-byte blocks; budget 1.',
  'dcm-v1-splice': 'def attack(oracle) -> dict[str, bytes] returns exactly {"ciphertext": ciphertext}. oracle.encrypt(message) accepts 16–96 bytes in whole 16-byte blocks; budget 2.',
  'dcm-v1-recover-x0': 'def attack(oracle) -> dict[str, bytes] returns exactly {"ciphertext": ciphertext}. oracle.encrypt(message) accepts 16–96 bytes in whole 16-byte blocks; budget 3. oracle.mulT, oracle.gfMul, and oracle.gfInv are free public helpers on 16-byte blocks.',
  'dcm-v2-forge': 'def attack(oracle) -> dict[str, int | bytes] returns exactly {"seq": seq, "ciphertext": ciphertext}. oracle.encrypt(seq, message) accepts a 32-bit integer sequence number and 16–96 bytes in whole blocks; budget 2, each sequence number once. Field helpers use big-endian 16-byte blocks.',
};

export const LECTURE_DEFINITIONS: readonly LectureDefinition[] = [
  {
    id: 'xor-mac', ref: 'M1', group: M_GROUP, metric: { kind: 'forgery' },
    label: 'M1 · XOR-MAC: T = E_K(M1) ⊕ … ⊕ E_K(Mm)',
    description: 'Each block is encrypted on its own and the results are XORed into one 16-byte tag.',
    inputHint: 'Messages: 16–128 bytes in whole 16-byte blocks. Tags: 16 bytes.',
    apiHint: tagApi(' (budget 0: you may not call it)'),
    card: card({ construction: 'T = E_K(M1) ⊕ E_K(M2) ⊕ … ⊕ E_K(Mm), E = AES-128, K fresh per game.', diagram: D.xorMacDiagram, game: forgeryGameText, budget: '0 calls to oracle.tag: forge without any tag.', predict: target }),
    starter: forgeryStarter(0, 16, 'No tag queries: find a message whose tag you know without the key.'),
    pythonStarter: pyForgeryStarter(0, 16, 'No tag queries: find a message whose tag you know without the key.'),
    create: (variant) => {
      const key = randomBytes(N);
      return forgeryGame(0, { tagLength: N, messageRule: WHOLE_BLOCKS, tag: async (m) => (variant === 'weak' ? xor(...(await Promise.all(blocks(m).map((b) => E(key, b))))) : cmac(key, m)) });
    },
  },
  {
    id: 'cbc-mac-variable', ref: 'M2', group: M_GROUP, metric: { kind: 'forgery' },
    label: 'M2 · Plain CBC-MAC on variable-length messages',
    description: 'CBC-MAC with a zero IV, used on messages of any whole-block length. (The original “Raw CBC-MAC” exercise above is the same construction with AES-256, eight queries and a public worked answer.)',
    inputHint: 'Messages: 16–128 bytes in whole 16-byte blocks. Tags: 16 bytes.',
    apiHint: tagApi(' at most once'),
    card: card({ construction: 'T = CBC_K(M): c0 = 0ⁿ, c_i = E_K(c_{i−1} ⊕ M_i), T = c_m. E = AES-128. Any number of blocks is accepted.', diagram: D.cbcMacDiagram('Plain CBC-MAC: each block is XORed into the chain and encrypted; the last chain value is the tag.'), game: forgeryGameText, budget: '1 call to oracle.tag.', predict: target }),
    starter: forgeryStarter(1, 16, 'Plain CBC-MAC accepts messages of any whole-block length.'),
    pythonStarter: pyForgeryStarter(1, 16, 'Plain CBC-MAC accepts messages of any whole-block length.'),
    create: (variant) => {
      const key = randomBytes(N);
      return forgeryGame(1, { tagLength: N, messageRule: WHOLE_BLOCKS, tag: (m) => (variant === 'weak' ? cbcMac(key, m) : cmac(key, m)) });
    },
  },
  {
    id: 'ecbc-same-key', ref: 'M3', group: M_GROUP, metric: { kind: 'forgery' },
    label: 'M3 · Encrypted CBC-MAC with the same key',
    description: 'Encrypted CBC-MAC normally uses a second, independent key for its final encryption. Here the same K is reused.',
    inputHint: 'Messages: 16–128 bytes in whole 16-byte blocks. Tags: 16 bytes.',
    apiHint: tagApi(' at most once'),
    card: card({ construction: 'T = E_K(CBC_K(M)): plain CBC-MAC under K, then one more AES call under the SAME key K.', diagram: D.cbcMacDiagram('CBC-MAC under K followed by one more encryption under the same key K.', { finalE: 'E_K' }), game: forgeryGameText, budget: '1 call to oracle.tag.', predict: target }),
    starter: forgeryStarter(1, 16, 'The final encryption reuses the CBC-MAC key.'),
    pythonStarter: pyForgeryStarter(1, 16, 'The final encryption reuses the CBC-MAC key.'),
    create: (variant) => {
      const key = randomBytes(N);
      return forgeryGame(1, { tagLength: N, messageRule: WHOLE_BLOCKS, tag: async (m) => (variant === 'weak' ? E(key, await cbcMac(key, m)) : cmac(key, m)) });
    },
  },
  {
    id: 'cbc-mac-count-appended', ref: 'M4', group: M_GROUP, metric: { kind: 'forgery' },
    label: 'M4 · CBC-MAC with the block count appended',
    description: 'A proposed fix for variable lengths: append a block encoding the number of message blocks, then run plain CBC-MAC.',
    inputHint: 'Messages: 16–128 bytes in whole 16-byte blocks. The count block is added by the MAC, not by you. Tags: 16 bytes.',
    apiHint: tagApi(' at most 3 times'),
    card: card({ construction: 'T = CBC_K(M ‖ ⟨m⟩), where ⟨m⟩ is the number of 16-byte blocks in M as a 128-bit big-endian block. E = AES-128.', diagram: D.cbcMacDiagram('Plain CBC-MAC over the message followed by a final block that encodes the block count m.', { lastBlock: '⟨m⟩' }), game: forgeryGameText, budget: '3 calls to oracle.tag.', predict: target, notes: ['Appending the length is not the same as prepending it: prepended-length CBC-MAC is secure for messages of known length, as the CBC-MAC panel above shows.'] }),
    starter: forgeryStarter(3, 16, 'The MAC appends ⟨m⟩, the block count, before running CBC-MAC.'),
    pythonStarter: pyForgeryStarter(3, 16, 'The MAC appends ⟨m⟩, the block count, before running CBC-MAC.'),
    create: (variant) => {
      const key = randomBytes(N);
      return forgeryGame(3, { tagLength: N, messageRule: WHOLE_BLOCKS, tag: (m) => (variant === 'weak' ? cbcMac(key, concat(m, countBlock(m.length / N))) : cmac(key, m)) });
    },
  },
  {
    id: 'ecbc-zero-padding', ref: 'M5', group: M_GROUP, metric: { kind: 'forgery' },
    label: 'M5 · Encrypted CBC-MAC with 0* padding',
    description: 'Encrypted CBC-MAC with independent keys, extended to any byte length by padding with zero bytes.',
    inputHint: 'Messages: 1–128 bytes, any length. Tags: 16 bytes.',
    apiHint: tagApi(' at most once with any length from 1 to 128 bytes'),
    card: card({ construction: 'T = E_K2(CBC_K1(pad(M))) with independent K1, K2. pad(M) appends zero bytes up to the next multiple of 16, and only when M is not already block-aligned.', diagram: D.cbcMacDiagram('Encrypted CBC-MAC: CBC-MAC under K1 over the zero-padded message, then one encryption under an independent key K2.', { finalE: 'E_K2', lastBlock: 'M_m‖0…0', caption: 'zero bytes fill the last block only when it is short' }), game: forgeryGameText, budget: '1 call to oracle.tag.', predict: target }),
    starter: forgeryStarter(1, 16, 'Short last blocks are filled with zero bytes; aligned messages are not padded.'),
    pythonStarter: pyForgeryStarter(1, 16, 'Short last blocks are filled with zero bytes; aligned messages are not padded.'),
    create: (variant) => {
      const k1 = randomBytes(N), k2 = randomBytes(N);
      return forgeryGame(1, { tagLength: N, messageRule: { min: 1, max: 128 }, tag: async (m) => (variant === 'weak' ? E(k2, await cbcMac(k1, zeroPad(m))) : cmac(k1, m)) });
    },
  },
  {
    id: 'secret-prefix-sha256', ref: 'M6', group: M_GROUP, metric: { kind: 'forgery' },
    label: 'M6 · Secret-prefix MAC: T = SHA-256(K ‖ x)',
    description: 'Prepend a secret key to the message and hash. |K| = 16 bytes, and that length is public. oracle.pad and oracle.resume are public SHA-256 tools that use no secret.',
    inputHint: 'Messages: 0–256 bytes. Tags: 32 bytes. oracle.pad(n) returns SHA-256 padding for an n-byte input; oracle.resume(digest, n, suffix) continues SHA-256 from a digest after n processed bytes.',
    apiHint: tagApi(' at most once; oracle.pad(n) and oracle.resume(digest, n, suffix) are free'),
    card: card({
      construction: 'T = SHA-256(K ‖ x), with a fresh secret 16-byte K. The key length (16 bytes) is stated and public.',
      diagram: D.prefixShaDiagram, game: forgeryGameText, budget: '1 call to oracle.tag. oracle.pad and oracle.resume are public SHA-256 tools (up to 256 calls) and do not count.', predict: target,
      notes: ['oracle.resume uses this lab’s own from-scratch SHA-256 core, the one the length-extension panel above uses; it is checked against NIST vectors and WebCrypto.'],
      links: [{ href: 'https://systemslibrarian.github.io/crypto-lab-babel-hash/', label: 'Babel Hash runs the same secret-prefix game with a hidden key length' }],
    }),
    starter: forgeryStarter(1, 32, 'Public tools: await oracle.pad(n), await oracle.resume(digest, n, suffix).'),
    pythonStarter: pyForgeryStarter(1, 32, 'Public tools, free: oracle.pad(n), oracle.resume(digest, n, suffix).'),
    create: (variant) => {
      const key = randomBytes(16);
      return forgeryGame(1, {
        tagLength: 32, messageRule: { max: 256 },
        tag: (m) => (variant === 'weak' ? sha256(concat(key, m)) : hmacSha256(key, m)),
        extra: {
          pad: { counted: false, run: (argument) => {
            if (typeof argument !== 'number' || !Number.isInteger(argument) || argument < 0 || argument > 4096) throw new Error('oracle.pad(n) needs a whole number of bytes n from 0 to 4096.');
            return sha256Pad(argument);
          } },
          resume: { counted: false, run: (argument) => {
            if (!Array.isArray(argument) || argument.length !== 3) throw new Error('oracle.resume needs three values: oracle.resume(digest, processedBytes, suffix).');
            const [digest, processed, suffix] = argument as unknown[];
            if (typeof processed !== 'number' || !Number.isInteger(processed) || processed < 0 || processed % 64 !== 0) throw new Error('oracle.resume: processedBytes must be a whole number of 64-byte SHA-256 blocks (secret + message + padding).');
            return sha256Resume(readBytes(digest, 'digest', { exact: 32 }), processed, readBytes(suffix, 'suffix', { max: 256 }));
          } },
        },
      });
    },
  },
  {
    id: 'cbc-zero-block', ref: 'A1', group: A_GROUP, metric: { kind: 'ciphertext-forgery' },
    label: 'A1 · CBC with a 0ⁿ redundancy block',
    description: 'Integrity by redundancy: append a block of zeros before CBC encryption, and reject any ciphertext whose last plaintext block is not all zero.',
    inputHint: 'oracle.encrypt(M): 16–96 bytes in whole blocks. Ciphertext: C0 ‖ C1 ‖ … ‖ C_{m+1}, one IV block plus one more block than M.',
    apiHint: encApi(' (budget 1)'),
    card: card({ construction: 'Enc: C0 random; CBC_K under IV C0 of M ‖ 0ⁿ. Dec: CBC-decrypt, accept only if the last plaintext block is 0ⁿ, and return the rest.', diagram: D.cbcEncDiagram('CBC encryption of the message followed by an all-zero block.', '0ⁿ', 'plaintext = M ‖ 0ⁿ'), game: ciphertextGameText, budget: '1 call to oracle.encrypt.', predict: ciphertextTarget }),
    starter: ciphertextStarter('Decryption accepts when the last plaintext block is all zeros.'),
    pythonStarter: pyCiphertextStarter('Decryption accepts when the last plaintext block is all zeros.'),
    create: (variant) => ciphertextGame(1, variant === 'weak' ? redundancyScheme(async () => new Uint8Array(N), { multipleOf: N, min: N, max: 6 * N }) : encryptThenMac({ multipleOf: N, min: N, max: 6 * N })),
  },
  {
    id: 'cbc-hash-redundancy', ref: 'A2', group: A_GROUP, metric: { kind: 'ciphertext-forgery' },
    label: 'A2 · CBC with a hash redundancy block h(M)',
    description: 'Like A1, but the redundancy block is an unkeyed hash of the message: h(M) = SHA-256(M) truncated to 128 bits. oracle.h(M) computes it for anyone.',
    inputHint: 'oracle.encrypt(M): 16–96 bytes in whole blocks. oracle.h(M): any message up to 96 bytes, returns 16 bytes.',
    apiHint: encApi(' (budget 1); oracle.h(M) is a free public tool'),
    card: card({ construction: 'Enc: C0 random; CBC_K under IV C0 of M ‖ h(M), h = SHA-256 truncated to 16 bytes (unkeyed). Dec: CBC-decrypt, split off the last block, accept only if it equals h(rest).', diagram: D.cbcEncDiagram('CBC encryption of the message followed by its truncated SHA-256 hash.', 'h(M)', 'plaintext = M ‖ h(M)'), game: ciphertextGameText, budget: '1 call to oracle.encrypt. oracle.h is public and free (up to 256 calls).', predict: ciphertextTarget }),
    starter: ciphertextStarter('Decryption accepts when the last plaintext block equals h(the blocks before it). Free: await oracle.h(M).'),
    pythonStarter: pyCiphertextStarter('Decryption accepts when the last plaintext block equals h(the blocks before it). Free: oracle.h(M).'),
    create: (variant) => {
      const rule: Rule = { multipleOf: N, min: N, max: 6 * N };
      const hTool: Record<string, KitMethod> = { h: { counted: false, run: (argument) => truncatedSha(readBytes(argument, 'oracle.h(M)', { max: 96 })) } };
      return ciphertextGame(1, variant === 'weak' ? redundancyScheme(truncatedSha, rule, hTool) : { ...encryptThenMac(rule), extra: hTool });
    },
  },
  {
    id: 'dual-counter-warmup', ref: 'A3', group: A_GROUP, metric: { kind: 'ciphertext-forgery' },
    label: 'A3 · Dual Counter warm-up (checksum block)',
    description: 'Each block is whitened, encrypted and whitened again, and a checksum block (the XOR of all message blocks) is added for integrity. This is the warm-up version; A6–A8 are the full Dual Counter Mode.',
    inputHint: 'oracle.encrypt(M): 16–96 bytes in whole blocks. Ciphertext: X0 ‖ C1 ‖ … ‖ C_{m+1}.',
    apiHint: encApi(' (budget 1)'),
    card: card({
      construction: 'C_i = E_K(M_i ⊕ X_i) ⊕ X_i for i = 1..m, and C_{m+1} = E_K(Σ ⊕ X_{m+1}) ⊕ X_{m+1} with checksum Σ = M1 ⊕ … ⊕ Mm. This lab’s choice for the offsets, stated here: X_i = E_K′(X0 + i) with an independent key K′, X0 random and sent as the first block. The exercise does not depend on how X_i is generated. Dec recomputes Σ and accepts if the last block decrypts to it.',
      diagram: D.dualCounterDiagram, game: ciphertextGameText, budget: '1 call to oracle.encrypt.', predict: ciphertextTarget,
      notes: ['The full Dual Counter Mode, with the final block whitened by x0 and the note’s two-query splice, is A6; A7 and A8 are the note’s other two attacks.'],
    }),
    starter: ciphertextStarter('Integrity comes from the checksum block Σ = M1 ⊕ … ⊕ Mm.'),
    pythonStarter: pyCiphertextStarter('Integrity comes from the checksum block Σ = M1 ⊕ … ⊕ Mm.'),
    create: (variant) => ciphertextGame(1, variant === 'weak' ? dualCounterWarmUp() : encryptThenMac({ multipleOf: N, min: N, max: 6 * N })),
  },
  {
    id: 'etm-same-key', ref: 'A4', group: A_GROUP, metric: { kind: 'ciphertext-forgery' },
    label: 'A4 · Encrypt-then-MAC, CBC + CBC-MAC with the same key',
    description: 'Encrypt-then-MAC is the right composition, but here the encryption and the MAC share one key.',
    inputHint: 'oracle.encrypt(M): exactly 48 bytes (3 blocks). Ciphertext: C0 ‖ C1 ‖ C2 ‖ C3 ‖ T, 80 bytes.',
    apiHint: encApi(' (exactly 3 blocks, budget 1)'),
    card: card({ construction: 'C0 random; C1..C3 = CBC_K(M1 M2 M3) under IV C0; T = CBC-MAC_K(C0 ‖ C1 ‖ C2 ‖ C3), fixed length, zero IV, the SAME key K. Dec checks T, then decrypts.', diagram: D.etmDiagram('CBC encryption under K followed by a CBC-MAC under the same key K over the IV and all ciphertext blocks.', 'MAC over C0 ‖ C1 ‖ C2 ‖ C3 with the SAME key K', 'CBC-MAC_K'), game: ciphertextGameText, budget: '1 call to oracle.encrypt.', predict: ciphertextTarget }),
    starter: ciphertextStarter('Messages are exactly 3 blocks; the ciphertext ends with a 16-byte CBC-MAC tag.'),
    pythonStarter: pyCiphertextStarter('Messages are exactly 3 blocks; the ciphertext ends with a 16-byte CBC-MAC tag.'),
    create: (variant) => ciphertextGame(1, variant === 'weak' ? sameKeyEtM() : encryptThenMac({ exact: 3 * N })),
  },
  {
    id: 'etm-iv-unauthenticated', ref: 'A5', group: A_GROUP, metric: { kind: 'ciphertext-forgery' },
    label: 'A5 · Encrypt-then-MAC with the IV left out of the MAC',
    description: 'Independent keys and a strong MAC, but the MAC covers C1..Cm only, not the IV C0.',
    inputHint: 'oracle.encrypt(M): 16–96 bytes in whole blocks. Ciphertext: C0 ‖ C1 ‖ … ‖ Cm ‖ T with a 32-byte T.',
    apiHint: encApi(' (budget 1)'),
    card: card({ construction: 'C0 random; C1..Cm = CBC_K1(M) under IV C0; T = HMAC-SHA256_K2(C1 ‖ … ‖ Cm) with an independent K2. The IV C0 is not authenticated. Dec checks T, then decrypts.', diagram: D.etmDiagram('CBC encryption under K1 followed by HMAC under an independent key K2 over the ciphertext blocks only, not the IV.', 'MAC over C1 … Cm only: the IV C0 is NOT covered', 'HMAC_K2'), game: ciphertextGameText, budget: '1 call to oracle.encrypt.', predict: ciphertextTarget }),
    starter: ciphertextStarter('The ciphertext ends with a 32-byte HMAC tag over C1..Cm.'),
    pythonStarter: pyCiphertextStarter('The ciphertext ends with a 32-byte HMAC tag over C1..Cm.'),
    create: (variant) => ciphertextGame(1, variant === 'weak' ? ivOmittedEtM() : encryptThenMac({ multipleOf: N, min: N, max: 6 * N })),
  },
  {
    id: 'dcm-v1-splice', ref: 'A6', group: A_GROUP, metric: { kind: 'ciphertext-forgery' },
    label: 'A6 · Dual Counter Mode, Variant 1: splicing',
    description: 'The NSA’s Dual Counter Mode (Boyle and Salter, 2001), Variant 1: a secret x0 fixed per key generates the offsets for every message, and a checksum block whitened by x0 provides integrity. Its designers argued that “an error in a cipher block causes all data in the packet to fail the integrity check.”',
    inputHint: 'oracle.encrypt(M): 16–96 bytes in whole blocks. Ciphertext: C1 ‖ … ‖ C_{j+1}, one block longer than M; there is no nonce block.',
    apiHint: encApi(' at most twice'),
    card: card({
      construction: 'Key (K, x0). x_i = f(x_{i−1}); C_i = E_K(P_i ⊕ x_i) ⊕ x_i for i = 1..j; C_{j+1} = E_K(P1 ⊕ … ⊕ Pj ⊕ x_{j+1}) ⊕ x0. E = AES-128. The same x0 is used for every message. Dec inverts each block and accepts only if the last block decrypts to the checksum. This lab’s f is multiplication by t in GF(2¹²⁸) mod t¹²⁸ + t⁷ + t² + t + 1 (the note does not fix it); this attack does not use f.',
      diagram: dcmDiagram(1), game: ciphertextGameText, budget: '2 calls to oracle.encrypt.', predict: ciphertextTarget,
      notes: [
        'The designers’ claim is true as far as it goes: this lab’s tests flip one random byte of a DCM ciphertext 400 times and decryption rejects all 400. A random error is not an attack. A splice is a chosen error.',
        'Source: P. Donescu, V. D. Gligor and D. Wagner, “A Note on NSA’s Dual Counter Mode of Encryption” (2001). DCM was designed by M. Boyle and C. Salter (NSA); the attacks are from Donescu, Gligor and Wagner. The note’s conclusion: reusing x0 across messages is the root cause, and a fresh x0 per message removes DCM’s speed advantage.',
      ],
      links: [
        { href: 'https://people.eecs.berkeley.edu/~daw/papers/dcm-prelim.pdf', label: 'Donescu, Gligor and Wagner (2001), the note (PDF)' },
        { href: 'https://systemslibrarian.github.io/crypto-lab-hidden-bit/', label: 'Hidden Bit H14–H15: the same mode’s secrecy attacks' },
      ],
    }),
    starter: ciphertextStarterN('Variant 1: the checksum block is whitened by the same x0 in every message.', 2),
    pythonStarter: pyCiphertextStarter('Variant 1: the checksum block is whitened by the same x0 in every message.', 2),
    create: (variant) => ciphertextGame(2, variant === 'weak' ? dcmV1Scheme() : dcmFreshScheme()),
  },
  {
    id: 'dcm-v1-recover-x0', ref: 'A7', group: A_GROUP, metric: { kind: 'ciphertext-forgery' },
    label: 'A7 · Dual Counter Mode, Variant 1: recover x0',
    description: 'The same Variant 1, attacked the other way the note describes: recover the secret x0 from two ciphertexts, then rewrite a block. This attack does depend on f, so it needs the field arithmetic (free public tools below).',
    inputHint: 'oracle.encrypt(M): 16–96 bytes in whole blocks. Free public tools: oracle.mulT(x) = f(x) = t·x, oracle.gfMul(a, b), oracle.gfInv(a), on 16-byte blocks.',
    apiHint: encApi(' at most 3 times; oracle.mulT, oracle.gfMul and oracle.gfInv are free'),
    card: card({
      construction: 'As A6. In GF(2¹²⁸), x_i = tⁱ·x0, and blocks are read big-endian (the first bit is the coefficient of t¹²⁷), so the block 00…05 is 1 + t².',
      diagram: dcmDiagram(1), game: ciphertextGameText, budget: '3 calls to oracle.encrypt. oracle.mulT, oracle.gfMul and oracle.gfInv are public and free (up to 64 calls).', predict: ciphertextTarget,
      notes: ['Source: Donescu, Gligor and Wagner (2001), Variant 1, Attack 1. DCM was designed by M. Boyle and C. Salter (NSA).'],
      links: [{ href: 'https://people.eecs.berkeley.edu/~daw/papers/dcm-prelim.pdf', label: 'Donescu, Gligor and Wagner (2001), the note (PDF)' }],
    }),
    starter: ciphertextStarterN('Variant 1. Free public tools: await oracle.mulT(x), await oracle.gfMul(a, b), await oracle.gfInv(a).', 3),
    pythonStarter: pyCiphertextStarter('Variant 1. Free public tools: oracle.mulT(x), oracle.gfMul(a, b), oracle.gfInv(a).', 3),
    create: (variant) => ciphertextGame(3, variant === 'weak' ? dcmV1Scheme(GF_TOOLS) : dcmFreshScheme(GF_TOOLS), 64),
  },
  {
    id: 'dcm-v2-forge', ref: 'A8', group: A_GROUP, metric: { kind: 'ciphertext-forgery' },
    label: 'A8 · Dual Counter Mode, Variant 2: forge a packet',
    description: 'DCM’s IPsec-oriented Variant 2 adds each packet’s header to x0: y0 = x0 + ⟨SEQ, SPI, padding⟩. Forge a packet under a sequence number the sender did use, with contents it never sent.',
    inputHint: `oracle.encrypt(seq, M): seq is a 32-bit sequence number (0 to 4,294,967,295), each used at most once; M is 16–96 bytes in whole blocks. SPI is fixed and public: 0x${DCM_SPI.toString(16).padStart(8, '0')}. Free public tools: oracle.mulT(x), oracle.gfMul(a, b), oracle.gfInv(a).`,
    apiHint: 'async function attack(oracle) returns { seq, ciphertext }. Call await oracle.encrypt(seq, M) at most twice, each seq once. You win if decryption under seq accepts and the oracle never returned that ciphertext for that seq.',
    card: card({
      construction: 'H = ⟨SEQ, SPI, padding⟩, padding = the complement of the 64-bit ⟨SEQ, SPI⟩. y0 = x0 + H as four 32-bit additions (big-endian words, carries do not cross words). y_i = f(y_{i−1}); C_i = E_K(P_i ⊕ y_i) ⊕ y_i; C_{j+1} = E_K(H ⊕ P1 ⊕ … ⊕ Pj ⊕ y_{j+1}) ⊕ y0. Dec under SEQ accepts only if the last block decrypts to that checksum. E = AES-128; x0 secret, fixed per key; f as in A6.',
      diagram: dcmDiagram(2),
      game: 'Packet-forgery game (INT-CTXT with sequence numbers). A fresh key starts each game. Query oracle.encrypt(seq, M) within the budget, each seq at most once, then return { seq, ciphertext }. You win if decryption under seq accepts it and oracle.encrypt never returned that exact ciphertext for that seq.',
      budget: '2 calls to oracle.encrypt, with two different sequence numbers. oracle.mulT, oracle.gfMul and oracle.gfInv are public and free (up to 64 calls).',
      predict: 'With the note’s sequence numbers, in what fraction of games does x0 + H_Q equal (x0 + H_P) ⊕ c, word by word, and how often will your forged packet be accepted? Write your prediction down before you run.',
      notes: ['Use the note’s sequence numbers SEQ_P = 100…0 and SEQ_Q = 110…0 (0x80000000 and 0xC0000000). The headers then differ, word by word, by c = ⟨010…0, 0…0, 110…0, 0…0⟩.', 'Source: Donescu, Gligor and Wagner (2001). DCM was designed by M. Boyle and C. Salter (NSA).'],
      links: [{ href: 'https://people.eecs.berkeley.edu/~daw/papers/dcm-prelim.pdf', label: 'Donescu, Gligor and Wagner (2001), the note (PDF)' }],
    }),
    starter: `async function attack(oracle) {
  // Variant 2: oracle.encrypt(seq, M) encrypts packet number seq. Each seq once, at most 2 calls.
  // Free public tools: await oracle.mulT(x), await oracle.gfMul(a, b), await oracle.gfInv(a).
  // ${HELPERS}
  const M = bytes(32);
  // const C = await oracle.encrypt(0x80000000, M);
  // TODO: forge a packet under a sequence number you used, with contents never sent under it.
  return { seq: 1, ciphertext: bytes(48) };
}`,
    pythonStarter: `def attack(oracle) -> dict[str, int | bytes]:
    # Variant 2: oracle.encrypt(seq, M) encrypts packet number seq. Each seq once, at most 2 calls.
    # Free public tools: oracle.mulT(x), oracle.gfMul(a, b), oracle.gfInv(a).
    # ${PY_HELPERS}
    M = bytes(32)
    # C = oracle.encrypt(0x80000000, M)
    # TODO: forge a packet under a sequence number you used, with contents never sent under it.
    return {"seq": 1, "ciphertext": bytes(48)}
`,
    create: (variant) => packetGame(2, variant),
  },
];

export function lectureExercises(variant: LectureVariant = 'weak'): StudentExercise<LectureAnswer>[] {
  return LECTURE_DEFINITIONS.map((definition) => ({
    id: definition.id,
    label: definition.label,
    group: definition.group,
    description: definition.description,
    inputHint: definition.inputHint,
    apiHint: definition.apiHint,
    metric: definition.metric,
    card: withReading(definition.id, definition.card),
    starter: definition.starter,
    python: { starter: definition.pythonStarter, apiHint: PYTHON_API[definition.id]! },
    ...(definition.id in HINTS ? { hints: HINTS[definition.id as keyof typeof HINTS] } : {}),
    ...(LECTURE_SOLUTIONS[definition.id] ? {
      worked: {
        source: LECTURE_SOLUTIONS[definition.id]!.js,
        pythonSource: LECTURE_SOLUTIONS[definition.id]!.python,
        title: LECTURE_SOLUTIONS[definition.id]!.title,
        prediction: LECTURE_SOLUTIONS[definition.id]!.prediction,
        explanation: LECTURE_SOLUTIONS[definition.id]!.explanation,
      },
    } : {}),
    // Each game parses its own answer shape before finish() sees it.
    createGame: () => definition.create(variant) as StudentGame<LectureAnswer>,
  }));
}
