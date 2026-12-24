import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { expect, test, type Page } from '@playwright/test';
import { build } from 'vite';
import { enterChallenge, useLanguage } from '../challenge-fixtures';
import { LECTURE_SOLUTIONS } from '../../src/challenge/lecture/solutions';
import { independentWilson, referencePlan, zeroControlPlan, type IntegerPlan } from './acceptance';
import { REF_CASES } from './ref-attacks';

const TRIALS = 200;
const results: Record<string, unknown>[] = [];

interface Batch { completed: number; errors: number; wins: number; success: number; low: number; high: number }

async function runBatch(page: Page, id: string, source: string, trials: number, language: 'python' | 'javascript'): Promise<Batch> {
  await page.locator('#student-exercise').selectOption(id);
  if (await page.locator('input[name="student-language"]').count()) await useLanguage(page, language);
  else if (language !== 'python') throw new Error('JavaScript must run only in the test-only dual-language fixture.');
  await page.locator('#student-code').fill(source);
  await page.locator('#student-trials').fill(String(trials));
  await page.locator('#student-run').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', /complete|error/, { timeout: 600_000 });
  const state = await page.locator('#student-state').getAttribute('data-state');
  if (state !== 'complete') throw new Error(`${id}: batch did not complete: ${await page.locator('#student-state').textContent()}`);
  return {
    completed: Number(await page.locator('#student-completed').textContent()),
    errors: Number(await page.locator('#student-errors').textContent()),
    wins: Number(await page.locator('#student-wins').textContent()),
    success: Number(await page.locator('#student-success').getAttribute('data-value')),
    low: Number(await page.locator('#student-interval').getAttribute('data-low')),
    high: Number(await page.locator('#student-interval').getAttribute('data-high')),
  };
}

function assertBatch(batch: Batch, plan: IntegerPlan, label: string): void {
  expect(batch.completed, `${label}: completed`).toBe(plan.trials);
  expect(batch.errors, `${label}: errors`).toBe(0);
  expect(batch.wins, `${label}: minimum wins`).toBeGreaterThanOrEqual(plan.minimumWins);
  expect(batch.wins, `${label}: maximum wins`).toBeLessThanOrEqual(plan.maximumWins);
  expect(batch.success, `${label}: success arithmetic`).toBeCloseTo(batch.wins / plan.trials, 12);
  const [low, high] = independentWilson(batch.wins, plan.trials);
  expect(batch.low, `${label}: Wilson low`).toBeCloseTo(low, 12);
  expect(batch.high, `${label}: Wilson high`).toBeCloseTo(high, 12);
}

let fixtureBuild: Promise<{ source: string; style: string }> | undefined;
function fixtureBundle(): Promise<{ source: string; style: string }> {
  return fixtureBuild ??= build({
    configFile: false,
    logLevel: 'silent',
    build: {
      lib: { entry: fileURLToPath(new URL('./mutants.fixture.ts', import.meta.url)), formats: ['es'] },
      rollupOptions: { output: { inlineDynamicImports: true } },
      write: false,
      minify: false,
      cssCodeSplit: false,
    },
  }).then((built) => {
    const outputs = (Array.isArray(built) ? built : [built]).flatMap((item) => ('output' in item ? item.output : []));
    const chunk = outputs.find((item) => item.type === 'chunk');
    const css = outputs.find((item) => item.type === 'asset' && item.fileName.endsWith('.css'));
    if (!chunk || chunk.type !== 'chunk') throw new Error('The lecture fixture did not build');
    return { source: chunk.code, style: css && css.type === 'asset' ? String(css.source) : '' };
  });
}

async function openFixture(page: Page, variant: 'weak' | 'sound'): Promise<void> {
  const bundle = await fixtureBundle();
  await page.route('**/__mutation-fixture__.html', (route) => route.fulfill({ contentType: 'text/html', body: '<!doctype html><html lang="en"><head><title>Lecture controls</title></head><body></body></html>' }));
  await page.goto('./__mutation-fixture__.html');
  await page.evaluate(async ({ source, style, selected }) => {
    if (style) { const element = document.createElement('style'); element.textContent = style; document.head.append(element); }
    const url = URL.createObjectURL(new Blob([source], { type: 'text/javascript' }));
    const fixture = await import(url) as typeof import('./mutants.fixture');
    fixture.mountControls(selected);
  }, { ...bundle, selected: variant });
}

test.describe.configure({ mode: 'serial', retries: 0 });

test.describe('lecture exercises on the production Python panel and JavaScript compatibility fixture', () => {
  for (const entry of REF_CASES) {
    test(`${entry.ref} ${entry.id}: fixed reference and negative-control gates`, async ({ page }) => {
      test.setTimeout(900_000);
      const reference = referencePlan(entry.ref, 'browser');
      const zero = zeroControlPlan(entry.ref, 'browser');

      await enterChallenge(page);
      const py = await runBatch(page, entry.id, entry.pythonAttack, reference.trials, 'python');
      assertBatch(py, reference, `${entry.ref} Python reference`);
      const pyNull = await runBatch(page, entry.id, entry.pythonNullAttack, zero.trials, 'python');
      assertBatch(pyNull, zero, `${entry.ref} Python null`);

      await openFixture(page, 'weak');
      const js = await runBatch(page, entry.id, entry.attack, reference.trials, 'javascript');
      assertBatch(js, reference, `${entry.ref} JavaScript compatibility reference`);
      const jsNull = await runBatch(page, entry.id, entry.nullAttack, zero.trials, 'javascript');
      assertBatch(jsNull, zero, `${entry.ref} JavaScript compatibility null`);

      results.push({
        ref: entry.ref, id: entry.id, kind: entry.kind, claim: entry.claim, stated: entry.statedText, trials: reference.trials,
        reference: { measured: js.success, wins: js.wins, wilson95: [js.low, js.high] },
        null: { measured: jsNull.success, wins: jsNull.wins, wilson95: [jsNull.low, jsNull.high] },
        python: { measured: py.success, wins: py.wins, wilson95: [py.low, py.high] },
        pythonNull: { measured: pyNull.success, wins: pyNull.wins, wilson95: [pyNull.low, pyNull.high] },
      });
    });
  }
});

test('the same attacks complete and lose against every sound control in both runtimes', async ({ page }) => {
  test.setTimeout(1_800_000);
  await openFixture(page, 'sound');
  for (const entry of REF_CASES) {
    const zero = zeroControlPlan(entry.ref, 'browser');
    const js = await runBatch(page, entry.id, entry.attack, zero.trials, 'javascript');
    assertBatch(js, zero, `${entry.ref} JavaScript sound control`);
    const py = await runBatch(page, entry.id, entry.pythonAttack, zero.trials, 'python');
    assertBatch(py, zero, `${entry.ref} Python sound control`);
    const record = results.find((row) => row.id === entry.id);
    if (record) Object.assign(record, {
      soundMutation: { measured: js.success, wins: js.wins, wilson95: [js.low, js.high] },
      soundMutationPython: { measured: py.success, wins: py.wins, wilson95: [py.low, py.high] },
    });
  }
});

test.describe('fail-closed behaviour on the production Python panel', () => {
  const cases: { name: string; id: string; source: string; message: RegExp }[] = [
    { name: 'over-budget query', id: 'cbc-mac-variable', source: 'def attack(oracle):\n    oracle.tag(bytes(16))\n    oracle.tag(bytes(16))\n    return {"message": bytes(48), "tag": bytes(16)}\n', message: /Over budget/ },
    { name: 'query on a budget-0 game', id: 'xor-mac', source: 'def attack(oracle):\n    oracle.tag(bytes(16))\n    return {"message": bytes(48), "tag": bytes(16)}\n', message: /Over budget/ },
    { name: 'wrong length', id: 'etm-same-key', source: 'def attack(oracle):\n    oracle.encrypt(bytes(32))\n    return {"ciphertext": bytes(80)}\n', message: /exactly 48 bytes/ },
    { name: 'code that throws', id: 'cbc-zero-block', source: 'def attack(oracle):\n    raise RuntimeError("student bug")\n', message: /student bug/ },
    { name: 'garbage return', id: 'secret-prefix-sha256', source: 'def attack(oracle):\n    return "forged"\n', message: /message, tag/i },
    { name: 'missing return', id: 'ecbc-zero-padding', source: 'def attack(oracle):\n    bytes(16)\n', message: /without returning anything/ },
    { name: 'time limit', id: 'dual-counter-warmup', source: 'def attack(oracle):\n    while True:\n        pass\n', message: /time limit/ },
  ];
  for (const failure of cases) {
    test(`${failure.name}: error, no estimate, then a clean recovery`, async ({ page }) => {
      test.setTimeout(180_000);
      await enterChallenge(page);
      await page.locator('#student-exercise').selectOption(failure.id);
      await page.locator('#student-code').fill(failure.source);
      await page.locator('#student-trials').fill('10');
      await page.locator('#student-run').click();
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 30_000 });
      await expect(page.locator('#student-state')).toContainText(failure.message);
      await expect(page.locator('#student-wins')).toHaveText('0');
      await expect(page.locator('#student-errors')).toHaveText('1');
      await expect(page.locator('#student-success')).toHaveText('—');
      await expect(page.locator('iframe')).toHaveCount(0);
      await page.locator('#student-code').fill(REF_CASES.find((entry) => entry.id === failure.id)!.pythonNullAttack);
      await page.locator('#student-run').click();
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 60_000 });
    });
  }

  test('a queried message and a returned ciphertext do not win', async ({ page }) => {
    await enterChallenge(page);
    await page.locator('#student-exercise').selectOption('cbc-mac-variable');
    await page.locator('#student-code').fill('def attack(oracle):\n    m = bytes(16)\n    return {"message": m, "tag": oracle.tag(m)}\n');
    await page.locator('#student-step').click();
    await expect(page.locator('#student-trial strong')).toHaveText('REPLAY DOES NOT WIN');
    await page.locator('#student-exercise').selectOption('etm-iv-unauthenticated');
    await page.locator('#student-code').fill('def attack(oracle):\n    return {"ciphertext": oracle.encrypt(bytes(16))}\n');
    await page.locator('#student-step').click();
    await expect(page.locator('#student-trial strong')).toHaveText('REPLAYED CIPHERTEXT DOES NOT WIN');
    // A Python list reaches the oracle as an array of numbers; the message it carried is still not fresh.
    await page.locator('#student-exercise').selectOption('cbc-mac-variable');
    await page.locator('#student-code').fill('def attack(oracle):\n    m = bytes(16)\n    return {"message": m, "tag": oracle.tag(list(m))}\n');
    await page.locator('#student-step').click();
    await expect(page.locator('#student-trial strong')).toHaveText('REPLAY DOES NOT WIN');
  });

  test('the lecture card shows construction, budget, diagram, credit and Python reference', async ({ page }) => {
    await enterChallenge(page);
    await page.locator('#student-exercise').selectOption('dual-counter-warmup');
    await expect(page.locator('#student-card')).toContainText('does not depend on how X_i is generated');
    await expect(page.locator('#student-card')).toContainText('is A6');
    await expect(page.locator('#student-card')).toContainText('Adapted from V. T. Hoang, CIS 5371 lecture notes (FSU).');
    await expect(page.locator('#student-card svg[role="img"]')).toHaveCount(1);
    await expect(page.locator('#student-python-reference')).toBeVisible();
    await expect(page.locator('#student-primer')).toBeHidden();
  });
});

const files = (dir: string): string[] => readdirSync(dir).flatMap((name) => {
  const path = join(dir, name);
  return statSync(path).isDirectory() ? files(path) : [path];
});

test('the built dist ships every worked solution and no source map', () => {
  const all = files('dist');
  expect(all.filter((path) => path.endsWith('.map'))).toEqual([]);
  const bodies = all.filter((name) => /\.(js|mjs|html|css|json|txt|svg)$/.test(name)).map((path) => [path, readFileSync(path, 'utf8')] as const);
  for (const [path, body] of bodies) expect(body, path).not.toMatch(/sourceMappingURL/);
  const bundle = bodies.map(([, body]) => body).join('\n');
  for (const [id, solution] of Object.entries(LECTURE_SOLUTIONS)) expect(bundle.includes(solution.title), `${id} solution title in dist`).toBe(true);
});

test.afterAll(() => {
  const completeCohort = results.length === REF_CASES.length
    && results.every((row) => 'soundMutation' in row && 'soundMutationPython' in row);
  if (!completeCohort) return;
  mkdirSync('docs/evidence', { recursive: true });
  const path = 'docs/evidence/lecture-exercises.json';
  const previous = existsSync(path) ? (JSON.parse(readFileSync(path, 'utf8')) as { rows: Record<string, unknown>[] }).rows : [];
  const merged = [...previous.filter((row) => !results.some((fresh) => fresh.id === row.id)), ...results.map((fresh) => ({ ...previous.find((row) => row.id === fresh.id), ...fresh }))];
  const order = REF_CASES.map((entry) => entry.id);
  merged.sort((a, b) => order.indexOf(String(a.id)) - order.indexOf(String(b.id)));
  writeFileSync(path, JSON.stringify({
    schema: 'mac-race-lecture-evidence/v2',
    recordedAt: new Date().toISOString(),
    harness: 'Production Python Challenge plus a test-only dual-language compatibility fixture; sound controls use the same shared workspace.',
    trialsPerOrdinaryBatch: TRIALS,
    rows: merged,
  }, null, 2) + '\n');
});
