export type TimingRow = {
  label: string;
  naiveMs: number;
  constantMs: number;
};

export type TimingDemo = {
  rows: TimingRow[];
  summary: string;
};

export function summarizeTimingRows(rows: TimingRow[]): string {
  const spread = (values: number[]) => Math.max(...values) - Math.min(...values);
  const naiveSpread = spread(rows.map((row) => row.naiveMs));
  const constantSpread = spread(rows.map((row) => row.constantMs));
  const comparison = constantSpread <= naiveSpread
    ? 'The full-scan comparison was flatter in this run.'
    : 'Measurement noise outweighed the expected shape in this run; repeat the measurement.';
  return `Measured spread across mismatch positions: naive ${naiveSpread.toFixed(3)} ms; full-scan ${constantSpread.toFixed(3)} ms. ${comparison} JavaScript timing is not a constant-time guarantee.`;
}

function toBytes(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

export function naiveEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

function measure(compare: (a: Uint8Array, b: Uint8Array) => boolean, a: Uint8Array, b: Uint8Array, rounds: number): number {
  const start = performance.now();
  for (let i = 0; i < rounds; i += 1) {
    compare(a, b);
  }
  const end = performance.now();
  return end - start;
}

export function runTimingDemo(rounds = 50000): TimingDemo {
  const real = toBytes('mac=5f93b8f7ccf93f2af1b047b4f4e8a2d3');
  const cases = [
    { label: 'Mismatch at byte 1', value: toBytes('Xac=5f93b8f7ccf93f2af1b047b4f4e8a2d3') },
    { label: 'Mismatch at middle', value: toBytes('mac=5f93b8f7ccf93f2af1b04700f4e8a2d3') },
    { label: 'Mismatch at final byte', value: toBytes('mac=5f93b8f7ccf93f2af1b047b4f4e8a2d4') }
  ];

  const rows = cases.map((entry) => ({
    label: entry.label,
    naiveMs: measure(naiveEqual, real, entry.value, rounds),
    constantMs: measure(constantTimeEqual, real, entry.value, rounds)
  }));

  return {
    rows,
    summary: summarizeTimingRows(rows)
  };
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

/**
 * The exact work `naiveEqual` does: how many byte comparisons (`a[i] !== b[i]`)
 * it runs before it returns.
 *
 * - Different lengths: it returns before the loop, so 0 comparisons. A guess of
 *   the wrong length therefore tells the attacker nothing about its bytes.
 * - Same length: one comparison per byte, up to and including the first
 *   difference; all `length` comparisons when every byte matches.
 *
 * So a guess that is wrong only at the last byte and the right tag both cost
 * `length` comparisons. Timing cannot tell them apart.
 */
export function naiveEqualComparisons(a: Uint8Array, b: Uint8Array): number {
  if (a.length !== b.length) return 0;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) return i + 1;
  }
  return a.length;
}

export type ServerReply = {
  /** The verdict `naiveEqual` returns: did the guess equal the stored tag? */
  accepted: boolean;
  /**
   * The simulated "time": exactly the number of byte comparisons `naiveEqual`
   * made for this guess. No noise is added.
   */
  comparisons: number;
};

export type NaiveCompareServer = {
  tagLength: number;
  queries: () => number;
  submit: (candidate: Uint8Array) => ServerReply;
};

// The attacker's only tool is a simulated server endpoint that checks a
// submitted tag with `naiveEqual`. Real `performance.now()` in a browser is far
// too noisy to see one byte comparison, so the server reports the comparison
// count directly. This is the signal a real attacker gets only after repeating
// each guess many times and averaging. Every reply is one query.
export function makeNaiveCompareServer(trueTag: Uint8Array): NaiveCompareServer {
  const stored = Uint8Array.from(trueTag);
  let queries = 0;
  return {
    tagLength: stored.length,
    queries: () => queries,
    submit(candidate: Uint8Array): ServerReply {
      queries += 1;
      return {
        accepted: naiveEqual(candidate, stored),
        comparisons: naiveEqualComparisons(candidate, stored),
      };
    },
  };
}

/** Filler for the bytes after the one being guessed. Any value works. */
export const FILLER_BYTE = 0x00;

export type TimingStep = {
  /** The guessed value that made the most comparisons. */
  value: number;
  /** The comparison count for each of the 256 guesses, indexed by value. */
  comparisons: number[];
};

/**
 * Timing step for byte `index` (0-based). `known` holds the bytes already
 * recovered in positions 0..index-1. Every guess is a full-length tag: the
 * known prefix, the guessed byte, then filler. A wrong guess stops the loop at
 * `index`, after `index + 1` comparisons; the right guess passes `index`, so it
 * makes at least `index + 2`. This only works while a byte follows `index`.
 */
export function guessByteByTiming(server: NaiveCompareServer, known: Uint8Array, index: number): TimingStep {
  const candidate = new Uint8Array(server.tagLength).fill(FILLER_BYTE);
  candidate.set(known.subarray(0, index));
  const comparisons: number[] = [];
  let value = 0;
  for (let guess = 0; guess < 256; guess += 1) {
    candidate[index] = guess;
    const reply = server.submit(candidate);
    comparisons.push(reply.comparisons);
    if (reply.comparisons > comparisons[value]!) value = guess;
  }
  return { value, comparisons };
}

export type AcceptanceStep = {
  /** The value the server accepted, or null if none was accepted. */
  value: number | null;
  /** How many guesses were sent, up to and including the accepted one. */
  tries: number;
};

/**
 * Last-byte step. Timing is flat here: with the first bytes right, every guess
 * makes all `tagLength` comparisons. So try the values in order and stop when
 * the server accepts one.
 */
export function guessLastByteByAcceptance(server: NaiveCompareServer, known: Uint8Array): AcceptanceStep {
  const last = server.tagLength - 1;
  const candidate = new Uint8Array(server.tagLength);
  candidate.set(known.subarray(0, last));
  for (let guess = 0; guess < 256; guess += 1) {
    candidate[last] = guess;
    if (server.submit(candidate).accepted) return { value: guess, tries: guess + 1 };
  }
  return { value: null, tries: 256 };
}

export type RecoveryMethod = 'timing' | 'acceptance';

export type RecoveryProgress = {
  byteIndex: number;
  byteValue: number;
  method: RecoveryMethod;
  recoveredHex: string;
  totalBytes: number;
  oracleQueries: number;
};

export type RecoveryResult = {
  trueTagHex: string;
  recoveredTagHex: string;
  bytesRecovered: number;
  totalBytes: number;
  /** Guesses sent for the timing steps: 256 for each byte before the last. */
  timingQueries: number;
  /** Guesses sent for the last byte (0 when the last byte was not asked for). */
  acceptanceQueries: number;
  oracleQueries: number;
  /** True only when the full recovered tag was accepted by the server. */
  accepted: boolean;
  success: boolean;
};

export type RecoveryOptions = {
  /** Use this stored tag instead of a random one (tests). */
  trueTag?: Uint8Array;
  /** Pause between bytes so the page can show progress. */
  pauseMs?: number;
};

/**
 * Recover the stored tag from a server that checks tags with `naiveEqual`.
 * Bytes 1 to tagLength-1 come from the timing signal (256 guesses each). The
 * last byte has no timing signal, so it comes from accept/reject (1 to 256
 * guesses). For a 16-byte tag: 15 × 256 = 3,840 timing queries, then 1 to 256
 * more, so 3,841 to 4,096 in all.
 */
export async function recoverTagByTimingAttack(
  tagLength = 16,
  onProgress?: (p: RecoveryProgress) => void,
  bytesToRecover?: number,
  options: RecoveryOptions = {}
): Promise<RecoveryResult> {
  const trueTag = options.trueTag ? Uint8Array.from(options.trueTag) : crypto.getRandomValues(new Uint8Array(tagLength));
  if (trueTag.length !== tagLength) throw new Error('The stored tag must have tagLength bytes.');
  const pauseMs = options.pauseMs ?? 35;
  const target = Math.max(0, Math.min(bytesToRecover ?? tagLength, tagLength));
  const server = makeNaiveCompareServer(trueTag);
  const recovered = new Uint8Array(tagLength);
  let timingQueries = 0;
  let acceptanceQueries = 0;
  let accepted = false;
  let found = 0;

  for (let i = 0; i < target; i += 1) {
    let value: number;
    let method: RecoveryMethod;
    if (i < tagLength - 1) {
      const before = server.queries();
      value = guessByteByTiming(server, recovered, i).value;
      timingQueries += server.queries() - before;
      method = 'timing';
    } else {
      const step = guessLastByteByAcceptance(server, recovered);
      acceptanceQueries = step.tries;
      if (step.value === null) break;
      value = step.value;
      accepted = true;
      method = 'acceptance';
    }
    recovered[i] = value;
    found = i + 1;
    if (onProgress) {
      onProgress({
        byteIndex: i,
        byteValue: value,
        method,
        recoveredHex: toHex(recovered.slice(0, i + 1)),
        totalBytes: tagLength,
        oracleQueries: server.queries(),
      });
    }
    if (pauseMs > 0) await new Promise((resolve) => setTimeout(resolve, pauseMs));
  }

  const recoveredHex = toHex(recovered.slice(0, found));
  return {
    trueTagHex: toHex(trueTag),
    recoveredTagHex: recoveredHex,
    bytesRecovered: found,
    totalBytes: tagLength,
    timingQueries,
    acceptanceQueries,
    oracleQueries: server.queries(),
    accepted,
    success: found === target && recoveredHex === toHex(trueTag.slice(0, target)),
  };
}

export function runTimingSelfTest(): boolean {
  const a = toBytes('abcdef');
  const b = toBytes('abcdef');
  const c = toBytes('abcdeg');
  return naiveEqual(a, b) && !naiveEqual(a, c) && constantTimeEqual(a, b) && !constantTimeEqual(a, c);
}
