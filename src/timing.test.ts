import { describe, expect, it } from 'vitest';
import {
  constantTimeEqual,
  FILLER_BYTE,
  guessByteByTiming,
  guessLastByteByAcceptance,
  makeNaiveCompareServer,
  naiveEqual,
  naiveEqualComparisons,
  recoverTagByTimingAttack,
  runTimingSelfTest,
  summarizeTimingRows,
} from './timing';

const enc = new TextEncoder();

describe('comparison primitives', () => {
  it('self-test passes', () => {
    expect(runTimingSelfTest()).toBe(true);
  });

  it('naiveEqual and constantTimeEqual agree on equality (any input)', () => {
    const cases: [string, string][] = [
      ['', ''],
      ['a', 'a'],
      ['abc', 'abc'],
      ['abc', 'abd'],
      ['abc', 'abcd'],
      ['xyz', 'xy'],
    ];
    for (const [a, b] of cases) {
      const x = enc.encode(a);
      const y = enc.encode(b);
      expect(constantTimeEqual(x, y)).toBe(naiveEqual(x, y));
    }
  });

  it('constantTimeEqual returns false on length mismatch without indexing OOB', () => {
    expect(constantTimeEqual(new Uint8Array([1, 2]), new Uint8Array([1]))).toBe(false);
  });
});

describe('timing-attack oracle byte recovery', () => {
  it('recovers the full tag: timing for each byte but the last, accept/reject for the last', async () => {
    const result = await recoverTagByTimingAttack(8);
    expect(result.success).toBe(true);
    expect(result.accepted).toBe(true);
    expect(result.recoveredTagHex).toBe(result.trueTagHex.slice(0, 16));
    // 256 timing guesses for each of the first 7 bytes, then the last byte is
    // tried in order 0x00, 0x01, ... until the server accepts it.
    const lastByte = Number.parseInt(result.trueTagHex.slice(14, 16), 16);
    expect(result.timingQueries).toBe(7 * 256);
    expect(result.acceptanceQueries).toBe(lastByte + 1);
    expect(result.oracleQueries).toBe(7 * 256 + lastByte + 1);
  });

  it('recovering a partial prefix still matches the true prefix', async () => {
    const result = await recoverTagByTimingAttack(16, undefined, 4);
    expect(result.bytesRecovered).toBe(4);
    expect(result.recoveredTagHex).toBe(result.trueTagHex.slice(0, 8));
  });
});

// A small seeded generator, so a failing random case can be replayed.
function seededBytes(seed: number): (n: number) => Uint8Array {
  let state = seed >>> 0 || 1;
  const next = (): number => {
    state ^= state << 13;
    state >>>= 0;
    state ^= state >>> 17;
    state ^= state << 5;
    state >>>= 0;
    return state;
  };
  return (n: number) => Uint8Array.from({ length: n }, () => next() & 0xff);
}

// Count how many bytes of `a` naiveEqual actually reads: one read of a[i] per
// comparison `a[i] !== b[i]`. This measures the real function, not a model.
function countedComparisons(a: Uint8Array, b: Uint8Array): { equal: boolean; reads: number } {
  let reads = 0;
  const watched = new Proxy(a, {
    get(target, prop) {
      if (typeof prop === 'string' && /^\d+$/.test(prop)) reads += 1;
      return Reflect.get(target, prop);
    },
  });
  const equal = naiveEqual(watched, b);
  return { equal, reads };
}

describe('the simulated server counts exactly what naiveEqual does', () => {
  it('the cost model equals naiveEqual\'s own comparison count on random inputs', () => {
    const bytes = seededBytes(0x6d616372);
    const pick = (n: number) => bytes(1)[0]! % n;
    let sameLength = 0;
    let fullMatches = 0;
    for (let trial = 0; trial < 3000; trial += 1) {
      const lengthA = pick(21);
      const a = bytes(lengthA);
      let b: Uint8Array;
      if (pick(4) === 0) {
        b = bytes(pick(21));
      } else {
        // Same length, sharing a random prefix, so every stopping point occurs.
        b = bytes(lengthA);
        b.set(a.subarray(0, pick(lengthA + 1)));
      }
      const measured = countedComparisons(a, b);
      expect(measured.equal).toBe(naiveEqual(a, b));
      expect(naiveEqualComparisons(a, b)).toBe(measured.reads);
      const reply = makeNaiveCompareServer(b).submit(a);
      expect(reply).toEqual({ accepted: measured.equal, comparisons: measured.reads });
      if (a.length === b.length) sameLength += 1;
      if (measured.equal) fullMatches += 1;
    }
    // The random cases really covered both branches and full matches.
    expect(sameLength).toBeGreaterThan(2000);
    expect(fullMatches).toBeGreaterThan(50);
  });

  it('a guess of the wrong length makes no comparisons, so a short prefix gives no signal', () => {
    const tag = seededBytes(7)(16);
    const server = makeNaiveCompareServer(tag);
    // The old attack sent only the bytes decided so far. naiveEqual rejects
    // those at the length check, so the right and wrong guesses look the same.
    for (let length = 1; length < 16; length += 1) {
      const counts = new Set<number>();
      for (let guess = 0; guess < 256; guess += 1) {
        const candidate = Uint8Array.from(tag.subarray(0, length));
        candidate[length - 1] = guess;
        const reply = server.submit(candidate);
        expect(reply.accepted).toBe(false);
        counts.add(reply.comparisons);
      }
      expect([...counts]).toEqual([0]);
    }
    // Too long is the same: rejected before any byte is compared.
    const longer = new Uint8Array(17);
    longer.set(tag);
    expect(server.submit(longer)).toEqual({ accepted: false, comparisons: 0 });
  });

  it('timing singles out each byte before the last: the right guess makes more comparisons', () => {
    const tag = seededBytes(11)(16);
    for (let index = 0; index < 15; index += 1) {
      const step = guessByteByTiming(makeNaiveCompareServer(tag), tag, index);
      expect(step.value).toBe(tag[index]);
      for (let guess = 0; guess < 256; guess += 1) {
        if (guess === tag[index]) expect(step.comparisons[guess]).toBeGreaterThanOrEqual(index + 2);
        else expect(step.comparisons[guess]).toBe(index + 1);
      }
    }
  });

  it('the last byte has no timing signal and is found only through acceptance', async () => {
    const tag = seededBytes(23)(16);
    tag[15] = 0xa7;
    const server = makeNaiveCompareServer(tag);
    // With bytes 1 to 15 right, all 256 guesses for byte 16 cost 16 comparisons:
    // a guess wrong only at byte 16 and the right tag take the same time.
    const timing = guessByteByTiming(server, tag, 15);
    expect(new Set(timing.comparisons)).toEqual(new Set([16]));
    expect(timing.value).toBe(0x00); // the first of 256 ties, not the tag byte
    let acceptedCount = 0;
    for (let guess = 0; guess < 256; guess += 1) {
      const candidate = Uint8Array.from(tag);
      candidate[15] = guess;
      if (server.submit(candidate).accepted) acceptedCount += 1;
    }
    expect(acceptedCount).toBe(1);
    expect(guessLastByteByAcceptance(makeNaiveCompareServer(tag), tag)).toEqual({ value: 0xa7, tries: 0xa8 });

    const methods: string[] = [];
    const result = await recoverTagByTimingAttack(16, (p) => methods.push(p.method), 16, { trueTag: tag, pauseMs: 0 });
    expect(methods).toEqual([...Array(15).fill('timing'), 'acceptance']);
    expect(result.acceptanceQueries).toBe(0xa8);
    expect(result.accepted).toBe(true);
    expect(result.success).toBe(true);
  });

  it('full recovery works with the stated noise (none: the exact comparison count)', async () => {
    const bytes = seededBytes(0x5eed);
    const tags = [
      new Uint8Array(16), // all filler bytes: every later byte already matches
      new Uint8Array(16).fill(0xff),
      Uint8Array.from({ length: 16 }, (_, i) => (i % 2 === 0 ? FILLER_BYTE : 0x80 + i)),
      ...Array.from({ length: 40 }, () => bytes(16)),
    ];
    for (const tag of tags) {
      const result = await recoverTagByTimingAttack(16, undefined, 16, { trueTag: tag, pauseMs: 0 });
      expect(result.success).toBe(true);
      expect(result.accepted).toBe(true);
      expect(result.recoveredTagHex).toBe(result.trueTagHex);
      expect(result.timingQueries).toBe(15 * 256);
      expect(result.acceptanceQueries).toBe(tag[15]! + 1);
      expect(result.oracleQueries).toBe(3840 + tag[15]! + 1);
      expect(result.oracleQueries).toBeGreaterThanOrEqual(3841);
      expect(result.oracleQueries).toBeLessThanOrEqual(4096);
    }
  });
});

describe('timing summary', () => {
  it('states the conclusion derived from the measured spreads', () => {
    const flatter = summarizeTimingRows([
      { label: 'a', naiveMs: 1, constantMs: 4 },
      { label: 'b', naiveMs: 8, constantMs: 5 },
    ]);
    expect(flatter).toContain('naive 7.000 ms; full-scan 1.000 ms');
    expect(flatter).toContain('flatter in this run');

    const noisy = summarizeTimingRows([
      { label: 'a', naiveMs: 1, constantMs: 1 },
      { label: 'b', naiveMs: 2, constantMs: 9 },
    ]);
    expect(noisy).toContain('Measurement noise outweighed');
  });
});
