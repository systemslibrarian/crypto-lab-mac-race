import '../styles/main.css';
import 'crypto-lab-hidden-bit/experiments/style.css';

import { runCmacSelfTest } from './cmac';
import { runGhashSelfTest } from './ghash';
import { runHmacSelfTest } from './hmac';
import { runLengthExtensionSelfTest } from './lengthext';
import { runPoly1305SelfTest } from './poly1305';
import { runTimingSelfTest } from './timing';
import { escapeHtml, renderApp } from './ui';
import { LECTURE_DEFINITIONS } from './challenge/lecture/exercises';
import { readingSectionMarkup } from './challenge/lecture/reading';
import { mountMacChallenge } from './challenge/panel';

async function runSelfTests(): Promise<void> {
  const checks = await Promise.all([
    runHmacSelfTest(),
    runCmacSelfTest(),
    Promise.resolve(runPoly1305SelfTest()),
    Promise.resolve(runGhashSelfTest()),
    runLengthExtensionSelfTest(),
    Promise.resolve(runTimingSelfTest())
  ]);

  if (checks.some((ok) => !ok)) {
    // Keep a visible signal in dev tools if an implementation drifts from known vectors.
    console.warn('One or more cryptographic self-tests failed.', checks);
  }
}

const app = document.querySelector<HTMLDivElement>('#app');
if (!app) throw new Error('Missing #app container');

renderApp(app);
const challenge = document.querySelector<HTMLElement>('#attack-challenge');
if (!challenge) throw new Error('Missing Attack Challenge panel');
mountMacChallenge(challenge);
const reading = document.querySelector<HTMLElement>('#lecture-reading');
if (!reading) throw new Error('Missing further-reading section');
const refs = new Map(LECTURE_DEFINITIONS.map((definition) => [definition.id, definition.ref] as const));
reading.innerHTML = readingSectionMarkup((id) => refs.get(id) ?? id, escapeHtml);
void runSelfTests();
