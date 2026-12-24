import { describe, expect, it } from 'vitest';
import { createStudentHelpers, STUDENT_HELPER_NAMES, type StudentGame } from 'crypto-lab-hidden-bit/experiments';
import { REF_CASES } from '../../../e2e/lecture/ref-attacks';
import { LECTURE_CREDIT } from './credit';
import { LECTURE_DEFINITIONS, lectureExercises, type LectureVariant } from './exercises';
import { addCounter, cbcDecrypt, cbcEncrypt, countBlock, E, randomBytes, toHex } from './primitives';
import { ecb } from '@noble/ciphers/aes.js';
import { referencePlan, zeroControlPlan } from '../../../e2e/lecture/acceptance';

/**
 * Node-side mirror of the worker: the same helper set in scope, the same
 * one-argument / many-argument oracle convention and missing-return rule.
 * The browser suite (e2e/lecture/) runs the same sources through the real
 * iframe/worker harness.
 */
async function play(source: string, game: StudentGame<unknown>): Promise<{ won: boolean; title: string }> {
  const helpers = createStudentHelpers();
  const attack = new Function('__helpers', `"use strict"; const {${STUDENT_HELPER_NAMES.join(', ')}} = __helpers; {\n${source}\n; return attack; }`)(helpers) as (oracle: unknown) => Promise<unknown>;
  const oracle = Object.fromEntries(Object.entries(game.oracles).map(([name, run]) => [name, (...args: unknown[]) => run(args.length > 1 ? args : args[0])]));
  try {
    const raw = await attack(oracle);
    if (raw === undefined) throw new Error('attack(oracle) finished without returning anything.');
    const outcome = await game.finish(game.parseResult(raw));
    return { won: outcome.won, title: outcome.title };
  } finally { game.dispose?.(); }
}

const create = (id: string, variant: LectureVariant = 'weak'): StudentGame<unknown> => {
  const found = LECTURE_DEFINITIONS.find((entry) => entry.id === id);
  if (!found) throw new Error(id);
  return found.create(variant) as StudentGame<unknown>;
};

async function successCount(id: string, source: string, variant: LectureVariant, trials: number): Promise<number> {
  let wins = 0;
  for (let trial = 0; trial < trials; trial += 1) wins += Number((await play(source, create(id, variant))).won);
  return wins;
}

describe('lecture primitives', () => {
  it('E_K is AES-128 (checked against the independent noble implementation)', async () => {
    for (let trial = 0; trial < 20; trial += 1) {
      const key = randomBytes(16), block = randomBytes(16);
      expect(toHex(await E(key, block))).toBe(toHex(ecb(key, { disablePadding: true }).encrypt(block)));
    }
  });

  it('unpadded CBC encryption and decryption round-trip and match the CBC equations', async () => {
    const key = randomBytes(16), iv = randomBytes(16), message = randomBytes(64);
    const c = await cbcEncrypt(key, iv, message);
    expect(c.length).toBe(64);
    expect(toHex(await cbcDecrypt(key, iv, c))).toBe(toHex(message));
    const first = await E(key, message.slice(0, 16).map((byte, i) => byte ^ iv[i]!));
    expect(toHex(c.slice(0, 16))).toBe(toHex(first));
  });

  it('⟨m⟩ and X0 + i are 128-bit big-endian with carry', () => {
    expect(toHex(countBlock(3))).toBe('00000000000000000000000000000003');
    expect(toHex(addCounter(Uint8Array.from({ length: 16 }, (_, i) => (i < 14 ? 0 : 255)), 1))).toBe('00000000000000000000000000010000');
  });
});

describe('cards and starters', () => {
  it('every card states construction, game and budget, asks for a prediction, and has a fresh diagram and the credit line', () => {
    for (const exercise of lectureExercises()) {
      expect(exercise.card?.construction, exercise.id).toBeTruthy();
      expect(exercise.card?.game, exercise.id).toBeTruthy();
      expect(exercise.card?.budget, exercise.id).toMatch(/\d call/);
      // The prediction row asks; the stated value is only in the worked solution, behind Show solution.
      expect(exercise.card?.predict, exercise.id).toMatch(/\?/);
      expect(exercise.card?.predict, exercise.id).not.toMatch(/probability|1\/4|1\/8|2⁻¹²⁸|\b1\b/);
      expect(exercise.card?.diagram, exercise.id).toMatch(/^<svg [^>]*role="img" aria-label="[^"]{20,}"/);
      expect(exercise.card?.credit).toBe(LECTURE_CREDIT);
      expect(exercise.worked?.title, exercise.id).toBeTruthy(); // solutions ship since Dec 2026
    }
  });

  it('A3 states its X_i derivation as this lab’s choice, says the exercise does not depend on it, and points to A6', () => {
    const a3 = lectureExercises().find((exercise) => exercise.id === 'dual-counter-warmup')!;
    expect(a3.card?.construction).toMatch(/This lab’s choice for the offsets/);
    expect(a3.card?.construction).toMatch(/does not depend on how X_i is generated/);
    expect(a3.card?.notes?.join(' ')).toMatch(/A6/);
  });

  it('starters contain no attack logic: no oracle call, placeholder answers only', () => {
    for (const exercise of lectureExercises()) {
      const code = exercise.starter.replace(/\/\/[^\n]*/g, '');
      expect(code, exercise.id).not.toMatch(/oracle\./);
      expect(code, exercise.id).toMatch(/return \{ (message, tag|ciphertext|seq: 1, ciphertext: bytes\(48\)) \};/);
    }
  });

  it('each starter runs, and loses', async () => {
    for (const exercise of lectureExercises()) expect((await play(exercise.starter, create(exercise.id))).won, exercise.id).toBe(false);
  });
});

describe.each(REF_CASES)('$ref $id: reference, null and sound-construction mutation', (entry) => {
  const trials = 200;
  it(`the reference attack reaches the stated success ${entry.statedText}`, async () => {
    const plan = referencePlan(entry.ref, 'unit');
    const wins = await successCount(entry.id, entry.attack, 'weak', plan.trials);
    expect(wins).toBeGreaterThanOrEqual(plan.minimumWins);
    expect(wins).toBeLessThanOrEqual(plan.maximumWins);
  }, 120_000);

  it('a do-nothing program that submits random bytes measures 0', async () => {
    const plan = zeroControlPlan(entry.ref, 'unit');
    expect(await successCount(entry.id, entry.nullAttack, 'weak', plan.trials)).toBe(0);
  }, 60_000);

  it('the same reference attack measures 0 against the sound construction', async () => {
    expect(await successCount(entry.id, entry.attack, 'sound', trials)).toBe(0);
  }, 60_000);
});

describe('fail-closed rules', () => {
  it('an over-budget query ends the game as an error, never a win', async () => {
    await expect(play('async function attack(oracle) { await oracle.tag(bytes(16)); await oracle.tag(bytes(32)); return { message: bytes(48), tag: bytes(16) }; }', create('cbc-mac-variable')))
      .rejects.toThrow(/Over budget/);
    await expect(play('async function attack(oracle) { await oracle.tag(bytes(16)); return { message: bytes(48), tag: bytes(16) }; }', create('xor-mac')))
      .rejects.toThrow(/Over budget/);
  });

  it('public tools do not count against the budget', async () => {
    const result = await play(REF_CASES.find((entry) => entry.ref === 'M6')!.attack, create('secret-prefix-sha256'));
    expect(result.won).toBe(true);
  });

  it('A8: sequence numbers 0 and 0x80000000 win every game, as the instructor note says', async () => {
    const worked = lectureExercises('weak').find((exercise) => exercise.id === 'dcm-v2-forge')!.worked!;
    const everyGame = worked.source
      .replace('SEQ_P = 0x80000000, SEQ_Q = 0xc0000000', 'SEQ_P = 0, SEQ_Q = 0x80000000')
      .replace("'40000000' + '00000000' + 'c0000000' + '00000000'", "'80000000' + '00000000' + '80000000' + '00000000'");
    expect(everyGame).toContain('SEQ_P = 0, SEQ_Q = 0x80000000');
    expect(everyGame).toContain("hex('80000000' + '00000000' + '80000000' + '00000000')");
    expect(await successCount('dcm-v2-forge', everyGame, 'weak', 100)).toBe(100);
    expect(await successCount('dcm-v2-forge', everyGame, 'sound', 100)).toBe(0);
  }, 20_000);

  it('the GF(2^128) tools allow the 64 calls the A7 and A8 cards state, and no more', async () => {
    for (const id of ['dcm-v1-recover-x0', 'dcm-v2-forge']) {
      const program = (calls: number) => `async function attack(oracle) { for (let i = 0; i < ${calls}; i += 1) await oracle.mulT(bytes(16, 1)); return { seq: 1, ciphertext: bytes(48) }; }`;
      const allowed = create(id);
      const answer = id === 'dcm-v2-forge' ? { seq: 1, ciphertext: new Uint8Array(48) } : { ciphertext: new Uint8Array(48) };
      for (let call = 0; call < 64; call += 1) await allowed.oracles.mulT!(new Uint8Array(16).fill(1));
      expect((await allowed.finish(allowed.parseResult(answer))).won, id).toBe(false);
      const source = id === 'dcm-v2-forge' ? program(65) : program(65).replace('seq: 1, ', '');
      const stopped = await play(source, create(id)).then(() => undefined, (error: unknown) => error as Error);
      expect(stopped, `${id}: the 65th public call must end the game`).toBeInstanceOf(Error);
      expect(stopped!.message, id).toMatch(/at most 64 calls/);
    }
  });

  it('forging a queried message is a replay, not a win', async () => {
    const result = await play('async function attack(oracle) { const m = bytes(16); return { message: m, tag: await oracle.tag(m) }; }', create('cbc-mac-variable'));
    expect(result).toEqual({ won: false, title: 'REPLAY DOES NOT WIN' });
  });

  it('a message queried as a list of numbers is still a replay, never a win', async () => {
    // Python lists reach the page's oracle as arrays of numbers, not Uint8Array.
    for (const id of ['cbc-mac-variable', 'ecbc-same-key', 'cbc-mac-count-appended', 'ecbc-zero-padding', 'secret-prefix-sha256']) {
      for (const variant of ['weak', 'sound'] as const) {
        const result = await play('async function attack(oracle) { const m = bytes(16); return { message: m, tag: await oracle.tag(Array.from(m)) }; }', create(id, variant));
        expect(result, `${id} ${variant}`).toEqual({ won: false, title: 'REPLAY DOES NOT WIN' });
      }
    }
  });

  it('submitting a ciphertext the oracle returned is a replay, not a win', async () => {
    for (const id of ['cbc-zero-block', 'etm-iv-unauthenticated']) {
      const result = await play('async function attack(oracle) { return { ciphertext: await oracle.encrypt(bytes(16)) }; }', create(id));
      expect(result, id).toEqual({ won: false, title: 'REPLAYED CIPHERTEXT DOES NOT WIN' });
    }
  });

  it('wrong lengths and wrong shapes are plain errors', async () => {
    await expect(play('async function attack(oracle) { await oracle.tag(bytes(15)); return { message: bytes(16), tag: bytes(16) }; }', create('cbc-mac-variable'))).rejects.toThrow(/Wrong length/);
    await expect(play('async function attack(oracle) { await oracle.encrypt(bytes(32)); return { ciphertext: bytes(80) }; }', create('etm-same-key'))).rejects.toThrow(/exactly 48 bytes/);
    await expect(play('async function attack(oracle) { return { message: bytes(16), tag: bytes(15) }; }', create('xor-mac'))).rejects.toThrow(/Wrong length/);
    await expect(play('async function attack(oracle) { return { ciphertext: bytes(48), extra: 1 }; }', create('cbc-zero-block'))).rejects.toThrow(/Unexpected/);
    await expect(play('async function attack(oracle) { return 1; }', create('cbc-zero-block'))).rejects.toThrow();
  });

  it('student code that throws or forgets to return is an error', async () => {
    await expect(play('async function attack(oracle) { throw new Error("bug"); }', create('xor-mac'))).rejects.toThrow('bug');
    await expect(play('async function attack(oracle) { const m = bytes(32); }', create('xor-mac'))).rejects.toThrow(/without returning/);
  });
});

describe('worked solutions ship on purpose (Prof. Hoang, 10 Dec 2026)', () => {
  it('every lecture exercise carries production Python and test-only JavaScript compatibility solutions', () => {
    for (const exercise of lectureExercises()) {
      expect(exercise.worked?.source, exercise.id).toMatch(/^async function attack\(oracle\)/);
      expect(exercise.worked?.pythonSource, exercise.id).toMatch(/^def attack\(oracle\) -> dict\[str, (?:bytes|int \| bytes)\]:/);
      expect(exercise.worked?.explanation.length, exercise.id).toBeGreaterThan(80);
    }
  });
});
