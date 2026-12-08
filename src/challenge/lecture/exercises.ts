import {
  createBudgetedGame, readBytes, readRecord,
  type KitMethod, type StudentExercise, type StudentExerciseCard, type StudentGame,
} from 'crypto-lab-hidden-bit/experiments';
import { LECTURE_CREDIT } from './credit';
import * as D from './diagrams';
import {
  addCounter, blocks, cbcDecrypt, cbcEncrypt, cmac, concat, countBlock, E, equalTag, hmacSha256, N,
  randomBytes, rawCbcMac, sha256, sha256Pad, sha256Resume, toHex, xor,
} from './primitives';

/**
 * Lecture-note exercises for MAC Race: message forgery (M1–M6) and ciphertext
 * forgery (A1–A5, with only the Dual Counter warm-up for A3).
 *
 * `weak` is what the page ships. `sound` swaps in a sound construction behind
 * the same oracle interface, so tests can show the same reference attack
 * measures about zero: CMAC for M1–M5, HMAC-SHA256 for M6, and Encrypt-then-MAC
 * with an independent HMAC-SHA256 key over IV ‖ ciphertext for A1–A5. Nothing
 * in the page can select `sound`. Reference attacks live only under e2e/ and
 * *.test.ts files.
 */
export type LectureVariant = 'weak' | 'sound';
export interface MessageForgery { readonly message: Uint8Array; readonly tag: Uint8Array }
export interface CiphertextForgery { readonly ciphertext: Uint8Array }
export type LectureAnswer = MessageForgery | CiphertextForgery;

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
      // Freshness is byte equality with every message the tag oracle saw.
      const fresh = !log.some((entry) => entry.method === 'tag' && entry.input instanceof Uint8Array && equalTag(entry.input, message));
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

function ciphertextGame(budget: number, scheme: Scheme): StudentGame<CiphertextForgery> {
  return createBudgetedGame<CiphertextForgery>({
    methods: {
      encrypt: { counted: true, run: (argument) => scheme.encrypt(readBytes(argument, 'oracle.encrypt(M)', scheme.messageRule)) },
      ...scheme.extra,
    },
    budget,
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

const card = (fields: Omit<StudentExerciseCard, 'credit'>): StudentExerciseCard => ({ ...fields, credit: LECTURE_CREDIT });
const forgeryGameText = 'Message-forgery game (UF-CMA). A fresh secret key starts each game. Query oracle.tag within the budget, then return { message, tag }. You win if the private verifier accepts and the message was never sent to oracle.tag.';
const ciphertextGameText = 'Ciphertext-forgery game (INT-CTXT). A fresh secret key starts each game. Query oracle.encrypt within the budget, then return { ciphertext }. You win if decryption accepts it (does not return ⊥) and oracle.encrypt never returned that exact ciphertext.';
const target = 'Target: success probability 1 for a correct attack within the budget. Predict your own program’s success before running.';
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
  readonly create: (variant: LectureVariant) => StudentGame<MessageForgery> | StudentGame<CiphertextForgery>;
}

const tagApi = (extra = ''): string => `async function attack(oracle) returns { message, tag }. Call await oracle.tag(message)${extra}. The submitted message must never have been tagged.`;
const encApi = (extra = ''): string => `async function attack(oracle) returns { ciphertext }. Call await oracle.encrypt(M) with whole 16-byte blocks${extra}. Split answers with blocks(C).`;

export const LECTURE_DEFINITIONS: readonly LectureDefinition[] = [
  {
    id: 'xor-mac', ref: 'M1', group: M_GROUP, metric: { kind: 'forgery' },
    label: 'M1 · XOR-MAC: T = E_K(M1) ⊕ … ⊕ E_K(Mm)',
    description: 'Each block is encrypted on its own and the results are XORed into one 16-byte tag.',
    inputHint: 'Messages: 16–128 bytes in whole 16-byte blocks. Tags: 16 bytes.',
    apiHint: tagApi(' (budget 0: you may not call it)'),
    card: card({ construction: 'T = E_K(M1) ⊕ E_K(M2) ⊕ … ⊕ E_K(Mm), E = AES-128, K fresh per game.', diagram: D.xorMacDiagram, game: forgeryGameText, budget: '0 calls to oracle.tag: forge without any tag.', predict: target }),
    starter: forgeryStarter(0, 16, 'No tag queries: find a message whose tag you know without the key.'),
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
    card: card({ construction: 'Enc: C0 random; CBC_K under IV C0 of M ‖ 0ⁿ. Dec: CBC-decrypt, accept only if the last plaintext block is 0ⁿ, and return the rest.', diagram: D.cbcEncDiagram('CBC encryption of the message followed by an all-zero block.', '0ⁿ', 'plaintext = M ‖ 0ⁿ'), game: ciphertextGameText, budget: '1 call to oracle.encrypt.', predict: target }),
    starter: ciphertextStarter('Decryption accepts when the last plaintext block is all zeros.'),
    create: (variant) => ciphertextGame(1, variant === 'weak' ? redundancyScheme(async () => new Uint8Array(N), { multipleOf: N, min: N, max: 6 * N }) : encryptThenMac({ multipleOf: N, min: N, max: 6 * N })),
  },
  {
    id: 'cbc-hash-redundancy', ref: 'A2', group: A_GROUP, metric: { kind: 'ciphertext-forgery' },
    label: 'A2 · CBC with a hash redundancy block h(M)',
    description: 'Like A1, but the redundancy block is an unkeyed hash of the message: h(M) = SHA-256(M) truncated to 128 bits. oracle.h(M) computes it for anyone.',
    inputHint: 'oracle.encrypt(M): 16–96 bytes in whole blocks. oracle.h(M): any message up to 96 bytes, returns 16 bytes.',
    apiHint: encApi(' (budget 1); oracle.h(M) is a free public tool'),
    card: card({ construction: 'Enc: C0 random; CBC_K under IV C0 of M ‖ h(M), h = SHA-256 truncated to 16 bytes (unkeyed). Dec: CBC-decrypt, split off the last block, accept only if it equals h(rest).', diagram: D.cbcEncDiagram('CBC encryption of the message followed by its truncated SHA-256 hash.', 'h(M)', 'plaintext = M ‖ h(M)'), game: ciphertextGameText, budget: '1 call to oracle.encrypt. oracle.h is public and free (up to 256 calls).', predict: target }),
    starter: ciphertextStarter('Decryption accepts when the last plaintext block equals h(the blocks before it). Free: await oracle.h(M).'),
    create: (variant) => {
      const rule: Rule = { multipleOf: N, min: N, max: 6 * N };
      const hTool: Record<string, KitMethod> = { h: { counted: false, run: (argument) => truncatedSha(readBytes(argument, 'oracle.h(M)', { max: 96 })) } };
      return ciphertextGame(1, variant === 'weak' ? redundancyScheme(truncatedSha, rule, hTool) : { ...encryptThenMac(rule), extra: hTool });
    },
  },
  {
    id: 'dual-counter-warmup', ref: 'A3', group: A_GROUP, metric: { kind: 'ciphertext-forgery' },
    label: 'A3 · Dual Counter warm-up (checksum block)',
    description: 'Each block is whitened, encrypted and whitened again, and a checksum block (the XOR of all message blocks) is added for integrity. This is the warm-up version; the full scheme is coming.',
    inputHint: 'oracle.encrypt(M): 16–96 bytes in whole blocks. Ciphertext: X0 ‖ C1 ‖ … ‖ C_{m+1}.',
    apiHint: encApi(' (budget 1)'),
    card: card({
      construction: 'C_i = E_K(M_i ⊕ X_i) ⊕ X_i for i = 1..m, and C_{m+1} = E_K(Σ ⊕ X_{m+1}) ⊕ X_{m+1} with checksum Σ = M1 ⊕ … ⊕ Mm. This lab’s provisional choice, stated here: X_i = E_K′(X0 + i) with an independent key K′, X0 random and sent as the first block. Dec recomputes Σ and accepts if the last block decrypts to it.',
      diagram: D.dualCounterDiagram, game: ciphertextGameText, budget: '1 call to oracle.encrypt.', predict: target,
      notes: ['Coming: the full Dual Counter exercise (final whitening with X0, and a two-query break) waits until the derivation of X_i is confirmed with the course notes.'],
    }),
    starter: ciphertextStarter('Integrity comes from the checksum block Σ = M1 ⊕ … ⊕ Mm.'),
    create: (variant) => ciphertextGame(1, variant === 'weak' ? dualCounterWarmUp() : encryptThenMac({ multipleOf: N, min: N, max: 6 * N })),
  },
  {
    id: 'etm-same-key', ref: 'A4', group: A_GROUP, metric: { kind: 'ciphertext-forgery' },
    label: 'A4 · Encrypt-then-MAC, CBC + CBC-MAC with the same key',
    description: 'Encrypt-then-MAC is the right composition, but here the encryption and the MAC share one key.',
    inputHint: 'oracle.encrypt(M): exactly 48 bytes (3 blocks). Ciphertext: C0 ‖ C1 ‖ C2 ‖ C3 ‖ T, 80 bytes.',
    apiHint: encApi(' (exactly 3 blocks, budget 1)'),
    card: card({ construction: 'C0 random; C1..C3 = CBC_K(M1 M2 M3) under IV C0; T = CBC-MAC_K(C0 ‖ C1 ‖ C2 ‖ C3), fixed length, zero IV, the SAME key K. Dec checks T, then decrypts.', diagram: D.etmDiagram('CBC encryption under K followed by a CBC-MAC under the same key K over the IV and all ciphertext blocks.', 'MAC over C0 ‖ C1 ‖ C2 ‖ C3 with the SAME key K', 'CBC-MAC_K'), game: ciphertextGameText, budget: '1 call to oracle.encrypt.', predict: target }),
    starter: ciphertextStarter('Messages are exactly 3 blocks; the ciphertext ends with a 16-byte CBC-MAC tag.'),
    create: (variant) => ciphertextGame(1, variant === 'weak' ? sameKeyEtM() : encryptThenMac({ exact: 3 * N })),
  },
  {
    id: 'etm-iv-unauthenticated', ref: 'A5', group: A_GROUP, metric: { kind: 'ciphertext-forgery' },
    label: 'A5 · Encrypt-then-MAC with the IV left out of the MAC',
    description: 'Independent keys and a strong MAC, but the MAC covers C1..Cm only, not the IV C0.',
    inputHint: 'oracle.encrypt(M): 16–96 bytes in whole blocks. Ciphertext: C0 ‖ C1 ‖ … ‖ Cm ‖ T with a 32-byte T.',
    apiHint: encApi(' (budget 1)'),
    card: card({ construction: 'C0 random; C1..Cm = CBC_K1(M) under IV C0; T = HMAC-SHA256_K2(C1 ‖ … ‖ Cm) with an independent K2. The IV C0 is not authenticated. Dec checks T, then decrypts.', diagram: D.etmDiagram('CBC encryption under K1 followed by HMAC under an independent key K2 over the ciphertext blocks only, not the IV.', 'MAC over C1 … Cm only: the IV C0 is NOT covered', 'HMAC_K2'), game: ciphertextGameText, budget: '1 call to oracle.encrypt.', predict: target }),
    starter: ciphertextStarter('The ciphertext ends with a 32-byte HMAC tag over C1..Cm.'),
    create: (variant) => ciphertextGame(1, variant === 'weak' ? ivOmittedEtM() : encryptThenMac({ multipleOf: N, min: N, max: 6 * N })),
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
    card: definition.card,
    starter: definition.starter,
    // Each game parses its own answer shape before finish() sees it.
    createGame: () => definition.create(variant) as StudentGame<LectureAnswer>,
  }));
}
