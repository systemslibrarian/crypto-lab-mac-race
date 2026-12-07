import type { StudentGame, StudentOutcome } from 'crypto-lab-hidden-bit/experiments';
import { equalTag, hex } from '../cbcmac/cbcmac';
import { makeMacOracle } from '../cbcmac/oracle';

export type MacChallengeVariant = 'raw' | 'cmac';
export interface Forgery {
  readonly message: Uint8Array;
  readonly tag: Uint8Array;
}

export const MAX_CHALLENGE_QUERIES = 8;
export const MAX_CHALLENGE_BYTES = 128;

function bytes(value: unknown, name: string): Uint8Array {
  if (!(value instanceof Uint8Array) && !Array.isArray(value)) {
    throw new Error(`${name} must be an array of bytes or Uint8Array.`);
  }
  if (value.length > MAX_CHALLENGE_BYTES) throw new Error(`${name} may contain at most ${MAX_CHALLENGE_BYTES} bytes.`);
  const out = new Uint8Array(value.length);
  for (let index = 0; index < value.length; index++) {
    const field = Array.isArray(value) ? Object.getOwnPropertyDescriptor(value, index) : undefined;
    if (Array.isArray(value) && (!field || !('value' in field))) {
      throw new Error(`${name} must be a dense array of ordinary byte values.`);
    }
    const byte: unknown = field ? field.value : value[index];
    if (typeof byte !== 'number' || !Number.isInteger(byte) || byte < 0 || byte > 255) {
      throw new Error(`${name} must contain only integer bytes from 0 through 255.`);
    }
    out[index] = byte;
  }
  return out;
}

function messageBytes(value: unknown): Uint8Array {
  const message = bytes(value, 'Message');
  if (message.length === 0 || message.length % 16 !== 0) {
    throw new Error('Messages must contain 16–128 bytes in whole 16-byte blocks. No padding is added.');
  }
  return message;
}

/** Strictly parse the final student submission; conversion never wraps bytes. */
export function parseForgeryResult(value: unknown): Forgery {
  if (!value || typeof value !== 'object' || Array.isArray(value) || value instanceof Uint8Array) {
    throw new Error('Return an object containing exactly message and tag.');
  }
  const prototype: unknown = Object.getPrototypeOf(value);
  const keys = Reflect.ownKeys(value);
  if ((prototype !== Object.prototype && prototype !== null) || keys.length !== 2 || !keys.includes('message') || !keys.includes('tag')) {
    throw new Error('Return an object containing exactly message and tag.');
  }
  const fields = value as Record<string, unknown>;
  for (const key of keys) {
    const field = Object.getOwnPropertyDescriptor(value, key);
    if (!field || !('value' in field)) throw new Error('Submission fields must be ordinary data values.');
  }
  const message = messageBytes(fields.message);
  const tag = bytes(fields.tag, 'Tag');
  if (tag.length !== 16) throw new Error('The submitted tag must contain exactly 16 bytes.');
  return { message, tag };
}

/**
 * The private MAC object and its verifier never cross the student boundary.
 * Each call samples an independent AES-256 key. Only tag(message) is exposed.
 */
export function createMacChallengeGame(variant: MacChallengeVariant): StudentGame<Forgery> {
  if (variant !== 'raw' && variant !== 'cmac') throw new Error('Unknown MAC challenge construction.');
  const privateOracle = makeMacOracle(variant);
  const queries: { message: Uint8Array; tag: Uint8Array }[] = [];
  let queryCount = 0;
  let pending = 0;
  let closed = false;
  let failed = false;

  const assertOpen = (): void => {
    if (closed || failed) throw new Error('This game has ended. Start a fresh game.');
  };

  return {
    oracles: Object.freeze({
      async tag(input: unknown): Promise<Uint8Array> {
        assertOpen();
        try {
          const message = messageBytes(input);
          queryCount += 1;
          if (queryCount > MAX_CHALLENGE_QUERIES) throw new Error(`A game allows at most ${MAX_CHALLENGE_QUERIES} tag queries.`);
          pending += 1;
          try {
            const tag = await privateOracle.mac(message);
            assertOpen();
            queries.push({ message: message.slice(), tag: tag.slice() });
            return tag.slice();
          } finally {
            pending -= 1;
          }
        } catch (error) {
          failed = true;
          throw error;
        }
      },
    }),
    parseResult: parseForgeryResult,
    async finish(answer: Forgery): Promise<StudentOutcome> {
      assertOpen();
      if (pending !== 0) {
        failed = true;
        throw new Error('Await every tag query before returning your submission.');
      }
      closed = true;
      const candidate = parseForgeryResult(answer);
      // Freshness is byte-for-byte message equality, independent of the tag.
      const fresh = !queries.some((query) => equalTag(query.message, candidate.message));
      // A previously tagged message is a loss even when its tag is valid.
      const verification = fresh ? await privateOracle.verify(candidate.message, candidate.tag) : undefined;
      const accepted = verification?.accepted === true;
      const won = fresh && accepted;
      const reason = !fresh ? 'ALREADY_QUERIED' : accepted ? 'OK' : 'TAG_MISMATCH';
      const explanation = !fresh
        ? 'This exact message was submitted to the tag oracle. Replaying its valid tag does not count as a fresh-message forgery.'
        : accepted
          ? 'The message was never tagged in this game, and the private receiver recomputed the MAC and accepted the submitted tag.'
          : 'The message was never tagged in this game, but the private receiver recomputed the MAC and rejected the submitted tag.';
      return {
        won,
        title: won ? 'FRESH FORGERY ACCEPTED' : !fresh ? 'REPLAY DOES NOT WIN' : 'FORGERY REJECTED',
        detail: `${explanation} Submitted message: ${hex(candidate.message)}. Submitted tag: ${hex(candidate.tag)}.`,
        queries: queries.map((query) => ({ method: 'tag', input: hex(query.message), output: hex(query.tag) })),
        record: {
          construction: variant,
          message: candidate.message.slice(),
          tag: candidate.tag.slice(),
          fresh,
          accepted,
          reason,
        },
      };
    },
    dispose(): void { closed = true; },
  };
}
