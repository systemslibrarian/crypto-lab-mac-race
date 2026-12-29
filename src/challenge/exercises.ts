import type { StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import { HINTS } from './hints';
import { createMacChallengeGame, type Forgery } from './game';

export const MAC_STARTER = `async function attack(oracle) {
  const message = new Uint8Array(16);
  // You can ask: const tag = await oracle.tag(message);
  // Return a valid tag for a message you never asked the oracle to tag.
  const tag = crypto.getRandomValues(new Uint8Array(16));
  return { message, tag };
}`;

export const EXTENSION_ATTACK = `async function attack(oracle) {
  const message = new Uint8Array(16);
  const tag = await oracle.tag(message);
  const forged = new Uint8Array(32);
  forged.set(message);
  for (let i = 0; i < 16; i++) {
    forged[16 + i] = message[i] ^ tag[i];
  }
  return { message: forged, tag };
}`;

/** Public diagnostic programs: both are valid programs but must lose. */
export const REPLAY_ATTACK = `async function attack(oracle) {
  const message = new Uint8Array(16);
  const tag = await oracle.tag(message);
  return { message, tag };
}`;

export const WRONG_TAG_ATTACK = `async function attack(oracle) {
  const message = new Uint8Array(16);
  const tag = await oracle.tag(message);
  const forged = new Uint8Array(32);
  forged.set(message);
  for (let i = 0; i < 16; i++) {
    forged[16 + i] = message[i] ^ tag[i];
  }
  tag[0] ^= 1;
  return { message: forged, tag };
}`;

const inputHint = 'Tag queries and the final message: 16–128 bytes in multiples of 16. Each element is an integer byte from 0 through 255. Tags contain exactly 16 bytes. At most eight tag queries per game; no padding is added.';
const apiHint = 'Write async function attack(oracle). Call await oracle.tag(message) with an array or Uint8Array; it returns a Uint8Array. Return { message, tag }, each a byte array or Uint8Array. The final message must never have been queried.';

export const MAC_EXERCISES: readonly StudentExercise<Forgery>[] = [
  {
    id: 'raw',
    label: 'Raw CBC-MAC · variable-length receiver',
    description: 'The oracle and receiver use AES-256 CBC-MAC with a zero IV and the final 16-byte chain value as the tag. Both accept any allowed message length. A valid tag on an unqueried message wins.',
    inputHint,
    apiHint,
    metric: { kind: 'forgery' },
    starter: MAC_STARTER,
    worked: {
      source: EXTENSION_ATTACK,
      title: 'ONE-QUERY EXTENSION FORGERY',
      prediction: 'Forgery success: 1 (100%) for this program against raw CBC-MAC, for every key.',
      explanation: 'For one block M, T = AES(K, M). Submit M followed by M XOR T, with tag T. The second AES input is T XOR (M XOR T) = M, so the final tag is T. The 32-byte message differs from the only queried 16-byte message. This is a fresh-message forgery, with no hidden challenge bit.',
    },
    hints: HINTS.raw,
    createGame: () => createMacChallengeGame('raw'),
  },
  {
    id: 'cmac',
    label: 'AES-CMAC · independent-key control',
    description: 'The oracle and receiver use AES-256 CMAC with a full 16-byte tag and their own fresh key. Only this CMAC tagging oracle is available. The input restriction is the same whole-block classroom subset as the raw example.',
    inputHint,
    apiHint,
    metric: { kind: 'forgery' },
    starter: MAC_STARTER,
    worked: {
      source: EXTENSION_ATTACK,
      title: 'TRY THE SAME EXTENSION AGAINST CMAC',
      prediction: 'The raw-CBC-MAC calculation does not give a 100% CMAC prediction. A finite run with no wins is not a proof of security.',
      explanation: 'CMAC masks the final complete block with a secret subkey before the final AES call. The tag from its own one-block oracle is therefore not the raw intermediate chain value needed by the cancellation above. Compare the result and explain which step of that raw-CBC-MAC argument fails. The control has no access to a raw-CBC-MAC oracle under the same key.',
    },
    hints: HINTS.cmac,
    createGame: () => createMacChallengeGame('cmac'),
  },
];
