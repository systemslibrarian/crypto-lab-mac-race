import { randomBytes } from 'node:crypto';
import { afterEach, describe, expect, it, vi } from 'vitest';
import * as privateMac from '../cbcmac/oracle';
import { createMacChallengeGame, type MacChallengeVariant } from './game';

const originalMakeMacOracle = privateMac.makeMacOracle;
const contexts = [
  { variant: 'raw', uniform: false },
  { variant: 'cmac', uniform: false },
  { variant: 'raw', uniform: true },
  { variant: 'cmac', uniform: true },
] as const;

/**
 * Test-only null fixture. Every context retains the real factory, fresh key,
 * message validation, query accounting and MAC work. A private wrapper replaces
 * successful MAC values with independent uniform 16-byte tags. There is no
 * production switch, public challenge bit, or alternative forgery metric.
 */
function gameFor(variant: MacChallengeVariant, uniform: boolean) {
  if (!uniform) return createMacChallengeGame(variant);
  const factory = vi.spyOn(privateMac, 'makeMacOracle').mockImplementation((kind, agreedLength) => {
    const keyed = originalMakeMacOracle(kind, agreedLength);
    return Object.freeze({
      ...keyed,
      async mac(message: Uint8Array) {
        await keyed.mac(message);
        return new Uint8Array(randomBytes(16));
      },
    });
  });
  try {
    return createMacChallengeGame(variant);
  } finally {
    // The created private object remains in its game; no later context shares it.
    factory.mockRestore();
  }
}

const tagKeys = Array.from({ length: 16 }, (_, index) => String(index));
const ended = 'This game has ended. Start a fresh game.';

async function errorShape(action: () => unknown | Promise<unknown>) {
  try {
    await action();
    return { constructor: 'NO_ERROR', name: 'NO_ERROR', message: 'The request unexpectedly succeeded.' };
  } catch (error) {
    const caught = error as Error;
    return { constructor: caught.constructor.name, name: caught.name, message: caught.message };
  }
}

const error = (message: string) => ({ constructor: 'Error', name: 'Error', message });

afterEach(() => { vi.restoreAllMocks(); });

describe('MAC tagging interface equivalence', () => {
  it('tag replies have the same canonical byte interface for raw, CMAC and uniform-tag controls', async () => {
    for (const { variant, uniform } of contexts) {
      for (const representation of ['array', 'Uint8Array']) {
        const game = gameFor(variant, uniform);
        expect(Object.keys(game.oracles), 'every context exposes only the tag oracle').toEqual(['tag']);
        let previous: ArrayBufferLike | undefined;
        for (let blocks = 1; blocks <= 8; blocks++) {
          const bytes = Uint8Array.from({ length: 16 * blocks }, (_, index) => (index * 29 + blocks) & 255);
          const result = await game.oracles.tag!(representation === 'array' ? [...bytes] : bytes);
          expect(result?.constructor, 'a tag reply must use the same Uint8Array constructor in every construction/control').toBe(Uint8Array);
          const tag = result as Uint8Array;
          expect({
            type: Object.prototype.toString.call(tag),
            array: Array.isArray(tag),
            length: tag.length,
            byteLength: tag.byteLength,
            bufferByteLength: tag.buffer.byteLength,
            byteOffset: tag.byteOffset,
            keys: Object.keys(tag),
          }, 'tag metadata must match the canonical 16-byte Uint8Array contract in every construction/control').toEqual({
            type: '[object Uint8Array]',
            array: false,
            length: 16,
            byteLength: 16,
            bufferByteLength: 16,
            byteOffset: 0,
            keys: tagKeys,
          });
          expect(Object.getPrototypeOf(tag)).toBe(Uint8Array.prototype);
          expect(tag.buffer, 'each query reply has its own canonical buffer').not.toBe(previous);
          expect([...tag].every((byte) => Number.isInteger(byte) && byte >= 0 && byte <= 255)).toBe(true);
          previous = tag.buffer;
        }
        game.dispose?.();
      }
    }
  });

  it('tag validation errors are identical across raw, CMAC and uniform-tag controls', async () => {
    const type = 'Message must be an array of bytes or Uint8Array.';
    const limit = 'Message may contain at most 128 bytes.';
    const length = 'Messages must contain 16–128 bytes in whole 16-byte blocks. No padding is added.';
    const byte = 'Message must contain only integer bytes from 0 through 255.';
    const dense = 'Message must be a dense array of ordinary byte values.';
    let getterCalls = 0;
    const invalid: { label: string; make: () => unknown; message: string }[] = [
      ...[undefined, null, true, 0, '00', {}, new ArrayBuffer(16), new DataView(new ArrayBuffer(16)), new Uint16Array(16)]
        .map((value) => ({ label: 'unsupported representation', make: () => value, message: type })),
      ...[0, 1, 15, 17, 127].map((size) => ({ label: `non-block length ${size}`, make: () => new Uint8Array(size), message: length })),
      ...[129, 144].map((size) => ({ label: `oversized length ${size}`, make: () => new Uint8Array(size), message: limit })),
      ...[-1, 256, 0.5, NaN, Infinity, '0', null].map((value) => ({ label: `invalid byte ${String(value)}`, make: () => Array(16).fill(value), message: byte })),
      { label: 'sparse array', make: () => new Array(16), message: dense },
      {
        label: 'accessor array',
        make: () => {
          const array = Array(16).fill(0) as number[];
          Object.defineProperty(array, '0', { get() { getterCalls += 1; return 0; } });
          return array;
        },
        message: dense,
      },
    ];
    for (const { variant, uniform } of contexts) {
      for (const specimen of invalid) {
        const game = gameFor(variant, uniform);
        expect(await errorShape(() => game.oracles.tag!(specimen.make())),
          `tag validation type and message must be construction-independent: ${specimen.label}`).toEqual(error(specimen.message));
        expect(await errorShape(() => game.oracles.tag!(new Uint8Array(16))),
          'a rejected query closes every construction/control with the same error').toEqual(error(ended));
        expect(await errorShape(() => game.finish({ message: new Uint8Array(32), tag: new Uint8Array(16) }))).toEqual(error(ended));
        game.dispose?.();
      }
      const limited = gameFor(variant, uniform);
      for (let query = 0; query < 8; query++) await limited.oracles.tag!(new Uint8Array(16));
      expect(await errorShape(() => limited.oracles.tag!(new Uint8Array(16))),
        'the ninth query has the exact same type and message in every construction/control')
        .toEqual(error('A game allows at most 8 tag queries.'));
      expect(await errorShape(() => limited.oracles.tag!(new Uint8Array(16)))).toEqual(error(ended));
      limited.dispose?.();
    }
    expect(getterCalls, 'validation must not execute input accessors in any context').toBe(0);
  });
});
