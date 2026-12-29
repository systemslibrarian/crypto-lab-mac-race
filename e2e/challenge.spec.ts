import { readFileSync } from 'node:fs';
import { createCipheriv, createHash } from 'node:crypto';
import { expect, test } from '@playwright/test';
import { EXTENSION_ATTACK_PYTHON } from '../src/challenge/lecture/solutions';
import { conditionalProgram, enterChallenge, runChallenge, scheduleChallengeKeys } from './challenge-fixtures';
import { boot } from './gate';
import { HINTS } from '../src/challenge/hints';

const PY_REPLAY = `def attack(oracle) -> dict[str, bytes]:
    message = bytes(16)
    return {"message": message, "tag": oracle.tag(message)}
`;
const PY_WRONG_TAG = `def attack(oracle) -> dict[str, bytes]:
    message = bytes(16)
    tag = bytearray(oracle.tag(message))
    forged = message + xor(message, tag)
    tag[0] ^= 1
    return {"message": forged, "tag": bytes(tag)}
`;

test.afterEach(async ({ page }) => {
  if (!process.env.MUTATION_ASSETS) return;
  const assets = JSON.parse(process.env.MUTATION_ASSETS) as Record<string, string>;
  for (const [path, digest] of Object.entries(assets)) {
    const response = await page.request.get(`./assets/${path}`);
    expect(createHash('sha256').update(await response.body()).digest('hex'), `MUTATION_ASSET_MISMATCH ${path}`).toBe(digest);
  }
});

test('the challenge opens on the lecture-note games, with the original exercises after them', async ({ page }) => {
  await boot(page);
  await page.getByRole('link', { name: '🎯 Challenge — write your own attack in Python and measure it →', exact: true }).click();
  await expect(page.locator('#student-exercise')).toHaveValue('xor-mac');
  const labels = await page.locator('#student-exercise optgroup').evaluateAll((nodes) => nodes.map((node) => node.getAttribute('label')));
  expect(labels).toEqual(['Lecture notes · forge a MAC', 'Lecture notes · forge a ciphertext', 'Forge a tag (original exercises)']);
  expect(await page.locator('#student-exercise optgroup').last().locator('option').evaluateAll((nodes) => nodes.map((node) => (node as HTMLOptionElement).value))).toEqual(['raw', 'cmac']);
});

test('MAC challenge accepts the real extension and reports only forgery probability', async ({ page }) => {
  await enterChallenge(page);
  await scheduleChallengeKeys(page);
  await expect(page.locator('#challenge')).toHaveAttribute('data-metric', 'forgery');
  expect(await page.locator('#student-code').inputValue()).toContain('secrets.token_bytes');
  await page.locator('#student-worked > summary').click();
  await expect(page.locator('#student-reference-values')).toContainText('100%');
  await page.locator('#student-load-worked').click();
  await page.locator('#student-step').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'step');
  await expect(page.locator('#student-trial strong')).toHaveText('FRESH FORGERY ACCEPTED');
  await expect(page.locator('#student-success')).toHaveText('—');
  await runChallenge(page, EXTENSION_ATTACK_PYTHON);
  await expect(page.locator('#student-completed')).toHaveText('20');
  await expect(page.locator('#student-wins')).toHaveText('20');
  await expect(page.locator('#student-losses')).toHaveText('0');
  await expect(page.locator('#student-errors')).toHaveText('0');
  await expect(page.locator('#student-advantage')).toHaveCount(0);
  await expect(page.locator('#student-world-counts')).toBeHidden();
  await expect(page.locator('#student-success')).toHaveText('100.00%');
  await expect(page.locator('#student-interval')).toContainText('interval for success:');
  const z = 1.959963984540054;
  expect(Number(await page.locator('#student-interval').getAttribute('data-low'))).toBeCloseTo(20 / (20 + z * z), 12);
  expect(Number(await page.locator('#student-interval').getAttribute('data-high'))).toBeCloseTo(1, 12);
  const estimateText = await page.locator('#student-estimate').innerText();
  expect(estimateText).not.toMatch(/advantage|50%|hidden bit/i);
});

test('MAC challenge replay and wrong-tag programs lose through the isolated runner', async ({ page }) => {
  await enterChallenge(page);
  await scheduleChallengeKeys(page);
  for (const [source, title] of [
    [PY_REPLAY, 'REPLAY DOES NOT WIN'],
    [PY_WRONG_TAG, 'FORGERY REJECTED'],
  ] as const) {
    await runChallenge(page, source);
    await expect(page.locator('#student-trial strong')).toHaveText(title);
    await expect(page.locator('#student-wins')).toHaveText('0');
    await expect(page.locator('#student-losses')).toHaveText('20');
    await expect(page.locator('#student-success')).toHaveText('0.00%');
    expect(Number(await page.locator('#student-interval').getAttribute('data-low'))).toBeCloseTo(0, 12);
    expect(Number(await page.locator('#student-interval').getAttribute('data-high'))).toBeCloseTo(1.959963984540054 ** 2 / (20 + 1.959963984540054 ** 2), 12);
  }
  await page.locator('#student-exercise').selectOption('cmac');
  await runChallenge(page, EXTENSION_ATTACK_PYTHON);
  await expect(page.locator('#student-trial strong')).toHaveText('FORGERY REJECTED');
  await expect(page.locator('#student-wins')).toHaveText('0');
  await expect(page.locator('#student-contract')).toContainText('own fresh key');
});

test('MAC challenge errors and timeouts invalidate the complete requested batch', async ({ page }) => {
  test.setTimeout(90_000);
  for (const action of [
    `raise RuntimeError("I abstain")`,
    `try:\n            oracle.tag([256])\n        except Exception:\n            pass\n        return {"message": message, "tag": tag}`,
    `while True:\n            pass`,
  ]) {
    await enterChallenge(page);
    await scheduleChallengeKeys(page, 20);
    await page.locator('#student-code').fill(conditionalProgram(action));
    await page.locator('#student-trials').fill('1000');
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 20_000 });
    expect(await page.locator('#student-completed').textContent()).toBe('20');
    expect(await page.locator('#student-wins').textContent()).toBe('20');
    expect(await page.locator('#student-errors').textContent(), 'the failed game remains in the ledger').toBe('1');
    expect(await page.locator('#student-attempted').textContent()).toBe('21');
    expect(await page.locator('#student-success').textContent(), 'an incomplete batch must not expose selected-sample success').toBe('—');
    await expect(page.locator('#student-comparison')).toContainText('No batch estimate');
    await expect(page.locator('#student-interval')).not.toHaveAttribute('data-low');
    await expect(page.locator('#student-export')).toBeDisabled();
    await expect(page.locator('#student-batches-failed')).toHaveText('1');
  }
});

test('MAC challenge stop preserves selected-prefix accounting without an estimate', async ({ page }) => {
  await enterChallenge(page);
  await scheduleChallengeKeys(page, 20);
  await page.locator('#student-code').fill(conditionalProgram('while True:\n            pass'));
  await page.locator('#student-trials').fill('1000');
  await page.locator('#student-run').click();
  await expect(page.locator('#student-attempted')).toHaveText('21');
  await page.locator('#student-stop').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'stopped');
  await expect(page.locator('#student-completed')).toHaveText('20');
  await expect(page.locator('#student-wins')).toHaveText('20');
  await expect(page.locator('#student-errors')).toHaveText('0');
  await expect(page.locator('#student-interrupted')).toHaveText('1');
  await expect(page.locator('#student-success')).toHaveText('—');
  await expect(page.locator('#student-interval')).not.toHaveAttribute('data-low');
  await expect(page.locator('#student-batches-stopped')).toHaveText('1');
});

test('MAC challenge export contains the actual fresh submission and no private key', async ({ page }) => {
  await enterChallenge(page);
  await scheduleChallengeKeys(page);
  await runChallenge(page, EXTENSION_ATTACK_PYTHON);
  const downloaded = page.waitForEvent('download');
  await page.locator('#student-export').click();
  const download = await downloaded;
  expect(download.suggestedFilename()).toBe('mac-race-challenge.json');
  const path = await download.path();
  expect(path).not.toBeNull();
  const record = JSON.parse(readFileSync(path!, 'utf8'));
  expect(record.exercise).toMatchObject({ id: 'raw', metric: 'forgery' });
  expect(record.counts).toEqual({ attempted: 20, completed: 20, wins: 20, losses: 0, errors: 0, interrupted: 0 });
  expect(record.statistics.wilson95.metric).toBe('successRate');
  expect(record.statistics.signedAdvantage).toBeUndefined();
  expect(record.perWorldCounts).toBeUndefined();
  expect(Object.keys(record.lastGame.record).sort()).toEqual(['accepted', 'construction', 'fresh', 'message', 'reason', 'tag']);
  const candidate = record.lastGame.record;
  const query = record.lastGame.queries[0];
  const independent = createCipheriv('aes-256-cbc', new Uint8Array(32).fill(3), new Uint8Array(16));
  independent.setAutoPadding(false);
  const expected = Buffer.concat([independent.update(Uint8Array.from(candidate.message)), independent.final()]).subarray(-16);
  expect(candidate.tag).toEqual([...expected]);
  expect(Buffer.from(candidate.message).toString('hex')).not.toBe(query.input);
  expect(candidate.fresh).toBe(true);
  expect(candidate.accepted).toBe(true);
  await page.locator('#student-code').fill(PY_REPLAY);
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'retired');
  await expect(page.locator('#student-success')).toHaveText('—');
  await expect(page.locator('#student-export')).toBeDisabled();
});

test('MAC challenge strict structured results and oracle bounds are enforced', async ({ page }) => {
  await enterChallenge(page);
  for (const source of [
    'def attack(oracle):\n    return 1\n',
    'def attack(oracle):\n    return {"message": bytes(16), "tag": bytes(15)}\n',
    'def attack(oracle):\n    return {"message": bytes(16), "tag": bytes(16), "key": 0}\n',
    'def attack(oracle):\n    for _ in range(9):\n        oracle.tag(bytes(16))\n    return {"message": bytes(32), "tag": bytes(16)}\n',
    'def attack(oracle):\n    oracle.verify(bytes(16))\n',
  ]) {
    await page.locator('#student-code').fill(source);
    await page.locator('#student-step').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error');
    await expect(page.locator('#student-errors')).toHaveText('1');
    await expect(page.locator('#student-completed')).toHaveText('0');
    await expect(page.locator('#student-success')).toHaveText('—');
  }
});

test('every exercise has its own three hints, opened one at a time above the solution', async ({ page }) => {
  await page.goto('./#challenge');
  const exercise = page.locator('#student-exercise');
  await expect(exercise).toBeVisible();
  const items = page.locator('#student-hint-list > li');
  const next = page.locator('#student-hint-next');
  const ids = await exercise.locator('option').evaluateAll((all) => all.map((option) => (option as HTMLOptionElement).value));
  expect([...ids].sort()).toEqual(Object.keys(HINTS).sort());
  for (const [id, hints] of Object.entries(HINTS)) {
    await exercise.selectOption(id);
    await expect(items).toHaveCount(0);
    for (const [index, text] of [hints.look, hints.idea, hints.outline].entries()) {
      await next.click();
      await expect(items).toHaveCount(index + 1);
      await expect(items.last().locator('p')).toHaveText(text);
    }
    await expect(next).toBeHidden();
  }
  expect(await page.locator('#student-hints').evaluate((hints) => hints.nextElementSibling?.id)).toBe('student-worked');
});
