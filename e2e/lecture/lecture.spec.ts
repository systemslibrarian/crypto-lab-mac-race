import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { expect, test, type Page } from '@playwright/test';
import { build } from 'vite';
import { enterChallenge, useLanguage } from '../challenge-fixtures';
import { LECTURE_SOLUTIONS } from '../../src/challenge/lecture/solutions';
import { REF_CASES } from './ref-attacks';

/**
 * Lecture-note exercises through the REAL harness: the production page's
 * Attack Challenge workspace, its isolated iframe/worker runtime, and its own
 * accounting and Wilson interval, read from the data attributes it renders.
 */
const TRIALS = 200;
/** A8's stated value is 1/4, not 1: more games keep its 95% interval narrow enough to mean something. */
const trialsFor = (id: string): number => (id === 'dcm-v2-forge' ? 600 : TRIALS);
const results: Record<string, unknown>[] = [];

interface Batch { completed: number; errors: number; success: number; low: number; high: number }

async function runBatch(page: Page, id: string, source: string, trials = TRIALS, language: 'python' | 'javascript' = 'javascript'): Promise<Batch> {
  await page.locator('#student-exercise').selectOption(id);
  await useLanguage(page, language);
  await page.locator('#student-code').fill(source);
  await page.locator('#student-trials').fill(String(trials));
  await page.locator('#student-run').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', /complete|error/, { timeout: 600_000 });
  const state = await page.locator('#student-state').getAttribute('data-state');
  if (state !== 'complete') throw new Error(`${id}: batch did not complete: ${await page.locator('#student-state').textContent()}`);
  return {
    completed: Number(await page.locator('#student-completed').textContent()),
    errors: Number(await page.locator('#student-errors').textContent()),
    success: Number(await page.locator('#student-success').getAttribute('data-value')),
    low: Number(await page.locator('#student-interval').getAttribute('data-low')),
    high: Number(await page.locator('#student-interval').getAttribute('data-high')),
  };
}

test.describe.configure({ mode: 'serial' });

test.describe('lecture exercises on the production page', () => {
  for (const entry of REF_CASES) {
    test(`${entry.ref} ${entry.id}: reference attack within the 95% interval of ${entry.statedText}; random bytes near zero`, async ({ page }) => {
      test.setTimeout(900_000);
      await enterChallenge(page);
      const trials = trialsFor(entry.id);
      const ref = await runBatch(page, entry.id, entry.attack, trials);
      expect(ref.completed).toBe(trials);
      expect(ref.errors).toBe(0);
      expect(entry.stated, `stated ${entry.statedText} inside [${ref.low}, ${ref.high}]`).toBeGreaterThanOrEqual(ref.low);
      expect(entry.stated).toBeLessThanOrEqual(ref.high + 1e-12);
      const nul = await runBatch(page, entry.id, entry.nullAttack);
      expect(nul.completed).toBe(TRIALS);
      expect(nul.success).toBe(0);
      // The same solution in Python, through Pyodide in the isolated worker.
      const py = await runBatch(page, entry.id, entry.pythonAttack, trials, 'python');
      expect(py.completed).toBe(trials);
      expect(py.errors).toBe(0);
      expect(entry.stated, `Python: stated ${entry.statedText} inside [${py.low}, ${py.high}]`).toBeGreaterThanOrEqual(py.low);
      expect(entry.stated).toBeLessThanOrEqual(py.high + 1e-12);
      const pyNull = await runBatch(page, entry.id, entry.pythonNullAttack, TRIALS, 'python');
      expect(pyNull.success).toBe(0);
      results.push({ ref: entry.ref, id: entry.id, kind: entry.kind, stated: entry.statedText, trials,
        reference: { measured: ref.success, wilson95: [ref.low, ref.high] },
        null: { measured: nul.success, wilson95: [nul.low, nul.high] },
        python: { measured: py.success, wilson95: [py.low, py.high] },
        pythonNull: { measured: pyNull.success, wilson95: [pyNull.low, pyNull.high] } });
    });
  }
});

test.describe('the same reference attacks against the sound constructions (mutation controls)', () => {
  test('every reference attack measures zero when the weak construction is swapped for a sound one', async ({ page }) => {
    test.setTimeout(1_800_000);
    const built = await build({
      configFile: false,
      logLevel: 'silent',
      build: { lib: { entry: fileURLToPath(new URL('./mutants.fixture.ts', import.meta.url)), formats: ['es'] }, write: false, minify: false, cssCodeSplit: false },
    });
    const outputs = (Array.isArray(built) ? built : [built]).flatMap((item) => ('output' in item ? item.output : []));
    const chunk = outputs.find((item) => item.type === 'chunk');
    const css = outputs.find((item) => item.type === 'asset' && item.fileName.endsWith('.css'));
    if (!chunk || chunk.type !== 'chunk') throw new Error('The sound-construction fixture did not build');
    // A same-origin blank page: Chromium aborts when a sandboxed iframe is
    // created under an about:blank parent, so serve a real http document.
    await page.route('**/__mutation-fixture__.html', (route) => route.fulfill({ contentType: 'text/html', body: '<!doctype html><html lang="en"><head><title>Mutation controls</title></head><body></body></html>' }));
    await page.goto('./__mutation-fixture__.html');
    await page.evaluate(async ({ source, style }) => {
      if (style) { const element = document.createElement('style'); element.textContent = style; document.head.append(element); }
      const url = URL.createObjectURL(new Blob([source], { type: 'text/javascript' }));
      const fixture = await import(url) as typeof import('./mutants.fixture');
      fixture.mountSoundControls();
    }, { source: chunk.code, style: css && css.type === 'asset' ? String(css.source) : '' });
    for (const entry of REF_CASES) {
      const batch = await runBatch(page, entry.id, entry.attack);
      expect(batch.completed, entry.id).toBe(TRIALS);
      expect(batch.success, entry.id).toBe(0);
      const pyBatch = await runBatch(page, entry.id, entry.pythonAttack, TRIALS, 'python');
      expect(pyBatch.completed, `${entry.id} (Python)`).toBe(TRIALS);
      expect(pyBatch.success, `${entry.id} (Python)`).toBe(0);
      const soundMutation = { measured: batch.success, wilson95: [batch.low, batch.high] };
      const soundMutationPython = { measured: pyBatch.success, wilson95: [pyBatch.low, pyBatch.high] };
      const record = results.find((row) => row.id === entry.id);
      if (record) Object.assign(record, { soundMutationPython });
      if (record) record.soundMutation = soundMutation;
      else results.push({ ref: entry.ref, id: entry.id, soundMutation, soundMutationPython });
    }
  });
});

test.describe('fail-closed behaviour on a lecture exercise', () => {
  const cases: { name: string; id: string; source: string; message: RegExp }[] = [
    { name: 'over-budget query', id: 'cbc-mac-variable', source: 'async function attack(oracle) { await oracle.tag(bytes(16)); await oracle.tag(bytes(16, 1)); return { message: bytes(48), tag: bytes(16) }; }', message: /Over budget/ },
    { name: 'query on a budget-0 game', id: 'xor-mac', source: 'async function attack(oracle) { await oracle.tag(bytes(16)); return { message: bytes(48), tag: bytes(16) }; }', message: /Over budget/ },
    { name: 'wrong length', id: 'etm-same-key', source: 'async function attack(oracle) { await oracle.encrypt(bytes(32)); return { ciphertext: bytes(80) }; }', message: /exactly 48 bytes/ },
    { name: 'code that throws', id: 'cbc-zero-block', source: 'async function attack(oracle) { throw new Error("student bug"); }', message: /student bug/ },
    { name: 'garbage return', id: 'secret-prefix-sha256', source: 'async function attack(oracle) { return "forged"; }', message: /Return an object \{ message, tag \}/ },
    { name: 'missing return', id: 'ecbc-zero-padding', source: 'async function attack(oracle) { const m = bytes(16); }', message: /without returning anything/ },
    { name: 'time limit', id: 'dual-counter-warmup', source: 'async function attack(oracle) { while (true) {} }', message: /time limit/ },
  ];
  for (const failure of cases) {
    test(`${failure.name}: the game is an error, not a win, and the page keeps working`, async ({ page }) => {
      await enterChallenge(page);
      await page.locator('#student-exercise').selectOption(failure.id);
      await page.locator('#student-code').fill(failure.source);
      await page.locator('#student-trials').fill('10');
      await page.locator('#student-run').click();
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 20_000 });
      await expect(page.locator('#student-state')).toContainText(failure.message);
      await expect(page.locator('#student-wins')).toHaveText('0');
      await expect(page.locator('#student-errors')).toHaveText('1');
      await expect(page.locator('#student-success')).toHaveText('—');
      await expect(page.locator('iframe')).toHaveCount(0);
      await page.locator('#student-code').fill(REF_CASES.find((entry) => entry.id === failure.id)!.nullAttack);
      await page.locator('#student-run').click();
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 60_000 });
    });
  }

  test('a queried message and a returned ciphertext do not win', async ({ page }) => {
    await enterChallenge(page);
    await page.locator('#student-exercise').selectOption('cbc-mac-variable');
    await page.locator('#student-code').fill('async function attack(oracle) { const m = bytes(16); return { message: m, tag: await oracle.tag(m) }; }');
    await page.locator('#student-step').click();
    await expect(page.locator('#student-trial strong')).toHaveText('REPLAY DOES NOT WIN');
    await page.locator('#student-exercise').selectOption('etm-iv-unauthenticated');
    await page.locator('#student-code').fill('async function attack(oracle) { return { ciphertext: await oracle.encrypt(bytes(16)) }; }');
    await page.locator('#student-step').click();
    await expect(page.locator('#student-trial strong')).toHaveText('REPLAYED CIPHERTEXT DOES NOT WIN');
  });

  test('the lecture card shows construction, budget, diagram, credit and the primer link', async ({ page }) => {
    await enterChallenge(page);
    await page.locator('#student-exercise').selectOption('dual-counter-warmup');
    await expect(page.locator('#student-card')).toContainText('does not depend on how X_i is generated');
    await expect(page.locator('#student-card')).toContainText('is A6');
    await expect(page.locator('#student-card')).toContainText('Adapted from V. T. Hoang, CIS 5371 lecture notes (FSU).');
    await expect(page.locator('#student-card svg[role="img"]')).toHaveCount(1);
    await expect(page.locator('#student-primer a')).toHaveAttribute('href', /\/learn\/write-an-adversary\/$/);
  });
});

const files = (dir: string): string[] => readdirSync(dir).flatMap((name) => {
  const path = join(dir, name);
  return statSync(path).isDirectory() ? files(path) : [path];
});

test('the built dist/ ships every worked solution and no source map', () => {
  // Until December 2026 this proved no reference attack shipped. The solutions
  // now ship on purpose (Prof. Hoang: "revealing solutions is fine").
  const all = files('dist');
  expect(all.filter((path) => path.endsWith('.map'))).toEqual([]);
  const bodies = all.filter((name) => /\.(js|mjs|html|css|json|txt|svg)$/.test(name)).map((path) => [path, readFileSync(path, 'utf8')] as const);
  for (const [path, body] of bodies) expect(body, path).not.toMatch(/sourceMappingURL/);
  const bundle = bodies.map(([, body]) => body).join('\n');
  for (const [id, solution] of Object.entries(LECTURE_SOLUTIONS)) expect(bundle.includes(solution.title), `${id} solution title in dist`).toBe(true);
});

test.afterAll(() => {
  if (!results.length) return;
  mkdirSync('docs/evidence', { recursive: true });
  const path = 'docs/evidence/lecture-exercises.json';
  const previous = existsSync(path) ? (JSON.parse(readFileSync(path, 'utf8')) as { rows: Record<string, unknown>[] }).rows : [];
  const merged = [...previous.filter((row) => !results.some((fresh) => fresh.id === row.id)), ...results.map((fresh) => ({ ...previous.find((row) => row.id === fresh.id), ...fresh }))];
  const order = REF_CASES.map((entry) => entry.id);
  merged.sort((a, b) => order.indexOf(String(a.id)) - order.indexOf(String(b.id)));
  writeFileSync(path, JSON.stringify({
    schema: 'mac-race-lecture-evidence/v1',
    recordedAt: new Date().toISOString(),
    harness: 'Production page Attack Challenge workspace (isolated iframe + worker per game); mutation rows use the same workspace bundle with sound constructions.',
    trialsPerBatch: TRIALS,
    rows: merged,
  }, null, 2) + '\n');
});
