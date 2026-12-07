import { createCipheriv } from 'node:crypto';
import { cmac } from '@noble/ciphers/aes.js';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { createMacChallengeGame, MAX_CHALLENGE_QUERIES, parseForgeryResult, type Forgery } from './game';
import { EXTENSION_ATTACK, REPLAY_ATTACK, WRONG_TAG_ATTACK } from './exercises';

const keyA = Uint8Array.from({ length: 32 }, (_, index) => index);
const keyB = Uint8Array.from({ length: 32 }, (_, index) => 255 - index);

function scheduleKeys(...keys: Uint8Array[]) {
  let next = 0;
  return vi.spyOn(crypto, 'getRandomValues').mockImplementation(((array: Uint8Array) => {
    if (!(array instanceof Uint8Array) || array.length !== 32) throw new Error('The game must request an AES-256 key.');
    const key = keys[next++];
    if (!key) throw new Error('Unexpected extra key request.');
    array.set(key);
    return array;
  }) as typeof crypto.getRandomValues);
}

function independentRaw(key: Uint8Array, message: Uint8Array): Uint8Array {
  const cipher = createCipheriv('aes-256-cbc', key, new Uint8Array(16));
  cipher.setAutoPadding(false);
  return new Uint8Array(Buffer.concat([cipher.update(message), cipher.final()]).subarray(-16));
}

function extend(message: Uint8Array, tag: Uint8Array): Uint8Array {
  return Uint8Array.from([...message, ...message.map((byte, index) => byte ^ tag[index]!)]);
}

async function tag(game: ReturnType<typeof createMacChallengeGame>, input: unknown): Promise<Uint8Array> {
  const output = await game.oracles.tag!(input);
  expect(output).toBeInstanceOf(Uint8Array);
  return output as Uint8Array;
}

async function runTrustedExample(source: string, variant: 'raw' | 'cmac' = 'raw') {
  const game = createMacChallengeGame(variant);
  // Only repository-owned reference programs execute in this Node test.
  // Visitor-authored programs use the shared isolated browser runtime.
  const attack = new Function(`${source}; return attack;`)() as
    (oracle: typeof game.oracles) => Promise<unknown>;
  return game.finish(game.parseResult(await attack(game.oracles)));
}

afterEach(() => { vi.restoreAllMocks(); });

describe('MAC Attack Challenge private challenger', () => {
  it('known-good extension is a fresh accepted forgery under the actual main key', async () => {
    scheduleKeys(keyA, keyB);
    const game = createMacChallengeGame('raw');
    const message = Uint8Array.from({ length: 16 }, (_, index) => index * 7);
    const observed = await tag(game, message);
    expect(observed).toEqual(independentRaw(keyA, message));
    const forged = extend(message, observed);
    expect(independentRaw(keyA, forged)).toEqual(observed);
    const outcome = await game.finish({ message: forged, tag: observed });
    expect(outcome.won, 'the real verifier must accept the algebraically valid fresh extension').toBe(true);
    expect(outcome.title).toBe('FRESH FORGERY ACCEPTED');
    expect(outcome.record).toMatchObject({ fresh: true, accepted: true, reason: 'OK' });
    expect(outcome.queries).toHaveLength(1);
  });

  it('known-bad modified tag is rejected by the real checker', async () => {
    scheduleKeys(keyA);
    const game = createMacChallengeGame('raw');
    const message = new Uint8Array(16);
    const observed = await tag(game, message);
    const forged = extend(message, observed);
    const wrongTag = observed.slice();
    wrongTag[0] ^= 1;
    expect(independentRaw(keyA, forged)).not.toEqual(wrongTag);
    const outcome = await game.finish({ message: forged, tag: wrongTag });
    expect(outcome.won, 'a fresh candidate with the wrong tag must lose').toBe(false);
    expect(outcome.title).toBe('FORGERY REJECTED');
    expect(outcome.record).toMatchObject({ fresh: true, accepted: false, reason: 'TAG_MISMATCH' });
  });

  it('known-bad queried message loses despite its valid tag and changed array representation', async () => {
    scheduleKeys(keyA, keyA);
    for (const queryIsArray of [true, false]) {
      const game = createMacChallengeGame('raw');
      const message = new Uint8Array(16).fill(37);
      const observed = await tag(game, queryIsArray ? [...message] : message);
      expect(observed).toEqual(independentRaw(keyA, message));
      const candidate = game.parseResult({ message: queryIsArray ? message : [...message], tag: [...observed] });
      const outcome = await game.finish(candidate);
      expect(outcome.won, 'freshness depends on bytes, never array identity or representation').toBe(false);
      expect(outcome.title).toBe('REPLAY DOES NOT WIN');
      expect(outcome.record).toMatchObject({ fresh: false, accepted: false, reason: 'ALREADY_QUERIED' });
    }
  });

  it('fresh-game keys are independent and a different key cannot verify the candidate', async () => {
    const entropy = scheduleKeys(keyA, keyB);
    const message = new Uint8Array(16).fill(19);
    const first = createMacChallengeGame('raw');
    const firstTag = await tag(first, message);
    expect(await tag(first, message)).toEqual(firstTag);
    const second = createMacChallengeGame('raw');
    const secondTag = await tag(second, message);
    expect(firstTag).toEqual(independentRaw(keyA, message));
    expect(secondTag).toEqual(independentRaw(keyB, message));
    expect(secondTag).not.toEqual(firstTag);
    expect(entropy).toHaveBeenCalledTimes(2);
    const candidate = new Uint8Array(32).fill(73);
    const tagUnderWrongKey = independentRaw(keyB, candidate);
    expect(tagUnderWrongKey).not.toEqual(independentRaw(keyA, candidate));
    expect((await first.finish({ message: candidate, tag: tagUnderWrongKey })).won).toBe(false);
    second.dispose?.();
  });

  it('CMAC control exposes only its own independent-key tags and verifies CMAC', async () => {
    scheduleKeys(keyA, keyB);
    const raw = createMacChallengeGame('raw');
    const control = createMacChallengeGame('cmac');
    const message = new Uint8Array(16);
    const rawTag = await tag(raw, message);
    const controlTag = await tag(control, message);
    expect(rawTag).toEqual(independentRaw(keyA, message));
    expect(controlTag).toEqual(cmac(message, keyB));
    expect(Object.keys(control.oracles)).toEqual(['tag']);
    expect('verify' in control.oracles).toBe(false);
    expect('key' in control.oracles).toBe(false);
    const candidate = extend(message, controlTag);
    expect(cmac(candidate, keyB)).not.toEqual(controlTag);
    expect((await control.finish({ message: candidate, tag: controlTag })).won).toBe(false);
    raw.dispose?.();
  });

  it('CMAC checker accepts an independently computed valid fresh tag', async () => {
    scheduleKeys(keyB);
    const game = createMacChallengeGame('cmac');
    const message = new Uint8Array(48).fill(91);
    const independentTag = cmac(message, keyB);
    expect((await game.finish({ message, tag: independentTag })).won).toBe(true);
  });

  it('canonical query bytes and transcript tags survive caller mutation', async () => {
    scheduleKeys(keyA);
    const game = createMacChallengeGame('raw');
    const input = Array(16).fill(3) as number[];
    const pending = tag(game, input);
    input.fill(4);
    const observed = await pending;
    const expected = independentRaw(keyA, new Uint8Array(16).fill(3));
    expect(observed).toEqual(expected);
    observed.fill(0);
    const outcome = await game.finish({ message: new Uint8Array(16).fill(3), tag: expected });
    expect(outcome.won).toBe(false);
    expect(outcome.record).toMatchObject({ fresh: false, reason: 'ALREADY_QUERIED' });
    expect(outcome.queries[0]).toMatchObject({ input: '03'.repeat(16), output: Buffer.from(expected).toString('hex') });
  });

  it('query limits and caught invalid queries permanently invalidate a game', async () => {
    scheduleKeys(keyA, keyA);
    const limited = createMacChallengeGame('raw');
    for (let query = 0; query < MAX_CHALLENGE_QUERIES; query++) await tag(limited, new Uint8Array(16));
    await expect(tag(limited, new Uint8Array(16))).rejects.toThrow('at most 8');
    await expect(limited.finish({ message: new Uint8Array(32), tag: new Uint8Array(16) })).rejects.toThrow('ended');
    const invalid = createMacChallengeGame('raw');
    await expect(tag(invalid, [256])).rejects.toThrow('integer bytes');
    await expect(invalid.finish({ message: new Uint8Array(32), tag: new Uint8Array(16) })).rejects.toThrow('ended');
  });

  it('pending, finished and disposed games cannot accept later submissions', async () => {
    scheduleKeys(keyA, keyA, keyA);
    const pending = createMacChallengeGame('raw');
    const unfinished = tag(pending, new Uint8Array(16)).catch((error: unknown) => error);
    await expect(pending.finish({ message: new Uint8Array(32), tag: new Uint8Array(16) })).rejects.toThrow('Await every');
    expect(await unfinished).toBeInstanceOf(Error);
    const finished = createMacChallengeGame('raw');
    const answer = { message: new Uint8Array(16), tag: independentRaw(keyA, new Uint8Array(16)) };
    expect((await finished.finish(answer)).won).toBe(true);
    await expect(finished.finish(answer)).rejects.toThrow('ended');
    await expect(tag(finished, new Uint8Array(16))).rejects.toThrow('ended');
    const disposed = createMacChallengeGame('raw');
    disposed.dispose?.();
    await expect(tag(disposed, new Uint8Array(16))).rejects.toThrow('ended');
  });

  it('public example programs exercise good, replay and wrong-tag outcomes', async () => {
    scheduleKeys(keyA, keyA, keyA, keyB);
    expect((await runTrustedExample(EXTENSION_ATTACK)).won).toBe(true);
    expect((await runTrustedExample(REPLAY_ATTACK)).won).toBe(false);
    expect((await runTrustedExample(WRONG_TAG_ATTACK)).won).toBe(false);
    expect((await runTrustedExample(EXTENSION_ATTACK, 'cmac')).won).toBe(false);
  });
});

describe('strict structured forgery contract', () => {
  const validMessage = () => Array(16).fill(0) as number[];
  const validTag = () => Array(16).fill(0) as number[];

  it.each([
    undefined, null, 0, 1, [], new Uint8Array(16), {},
    { message: validMessage() },
    { message: validMessage(), tag: validTag(), extra: 0 },
    { message: [], tag: validTag() },
    { message: Array(17).fill(0), tag: validTag() },
    { message: Array(144).fill(0), tag: validTag() },
    { message: validMessage(), tag: Array(15).fill(0) },
    { message: validMessage(), tag: Array(17).fill(0) },
    { message: Array(16).fill(-1), tag: validTag() },
    { message: Array(16).fill(256), tag: validTag() },
    { message: Array(16).fill(1.5), tag: validTag() },
    { message: Array(16).fill('0'), tag: validTag() },
    { message: validMessage(), tag: Array(16).fill(NaN) },
    { message: new Array(16), tag: validTag() },
  ])('rejects malformed submissions without coercion: %j', (input) => {
    expect(() => parseForgeryResult(input)).toThrow();
  });

  it('rejects getters and inherited fields without invoking them', () => {
    let invoked = false;
    const object = { get message() { invoked = true; return validMessage(); }, tag: validTag() };
    expect(() => parseForgeryResult(object)).toThrow('data values');
    expect(invoked).toBe(false);
    expect(() => parseForgeryResult(Object.create({ message: validMessage(), tag: validTag() }))).toThrow('exactly');
    const array = validMessage();
    Object.defineProperty(array, '0', { get() { invoked = true; return 0; } });
    expect(() => parseForgeryResult({ message: array, tag: validTag() })).toThrow('ordinary byte');
    expect(invoked).toBe(false);
  });

  it('copies accepted submission bytes before asynchronous verification', () => {
    const message = validMessage();
    const tag = new Uint8Array(16).fill(7);
    const parsed: Forgery = parseForgeryResult({ message, tag });
    message[0] = 12;
    tag[0] = 13;
    expect(parsed.message).toEqual(new Uint8Array(16));
    expect(parsed.tag).toEqual(new Uint8Array(16).fill(7));
  });
});
