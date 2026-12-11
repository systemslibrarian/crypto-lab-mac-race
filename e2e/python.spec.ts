import { expect, test, type Page } from '@playwright/test';
import { LECTURE_SOLUTIONS } from '../src/challenge/lecture/solutions';
import { boot, scan } from './gate';

/**
 * Python in the Challenge (Pyodide in an isolated worker), the share
 * link, and the printable worksheets. Fail-closed paths are named one per test.
 */
async function enterPython(page: Page): Promise<void> {
  await boot(page);
  await page.getByRole('link', { name: '🎯 Challenge — write your own attack in Python and measure it →', exact: true }).click();
  await expect(page.locator('#challenge')).toBeVisible();
}

test('Python is the default, nothing loads from pyodide/ until Python runs, and the A6 splice is accepted', async ({ page }) => {
  test.setTimeout(180_000);
  const requests: string[] = [];
  page.on('request', (request) => { if (request.url().includes('/pyodide/')) requests.push(request.url()); });
  await enterPython(page);
  await expect(page.locator('input[name="student-language"]')).toHaveCount(0);
  expect(requests).toEqual([]);
  await page.locator('#student-exercise').selectOption('dcm-v1-splice');
  await page.locator('#student-code').fill(LECTURE_SOLUTIONS['dcm-v1-splice']!.python);
  await page.locator('#student-step').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'step', { timeout: 120_000 });
  await expect(page.locator('#student-trial strong')).toHaveText('FORGED CIPHERTEXT ACCEPTED');
  expect(requests.length).toBeGreaterThan(0);
  await scan(page, 'MAC challenge / Python single game');
});

test('the A8 packet game: a replayed packet does not win, in Python', async ({ page }) => {
  test.setTimeout(180_000);
  await enterPython(page);
  await page.locator('#student-exercise').selectOption('dcm-v2-forge');
  await page.locator('#student-code').fill('def attack(oracle) -> dict[str, int | bytes]:\n    c = oracle.encrypt(5, bytes(32))\n    return {"seq": 5, "ciphertext": c}\n');
  await page.locator('#student-step').click();
  await expect(page.locator('#student-trial strong')).toHaveText('REPLAYED PACKET DOES NOT WIN', { timeout: 120_000 });
});

test('FAIL-CLOSED: Pyodide fails to load: the page says so and links the take-home kit', async ({ page }) => {
  await page.route('**/pyodide/**', (route) => route.fulfill({ status: 404, body: 'gone' }));
  await enterPython(page);
  await page.locator('#student-code').fill('def attack(oracle) -> dict[str, bytes]:\n    return {"message": bytes(32), "tag": bytes(16)}\n');
  await page.locator('#student-run').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 30_000 });
  await expect(page.locator('#student-state')).toContainText('Python could not be loaded');
  await expect(page.locator('#student-python-fallback a')).toHaveAttribute('href', /mac-race-python-kit\.zip$/);
  await expect(page.locator('#student-wins')).toHaveText('0');
});

test('Share my solution: the program travels in the fragment and opens on the Challenge without running', async ({ page, context }) => {
  await enterPython(page);
  await page.locator('#student-exercise').selectOption('dcm-v1-recover-x0');
  await page.locator('#student-code').fill('def attack(oracle) -> dict[str, bytes]:\n    return {"ciphertext": bytes(48)}  # shared\n');
  await page.locator('#student-share').click();
  const link = await page.locator('#student-share-link').inputValue();
  expect(new URL(link).search).toBe('');
  const second = await context.newPage();
  await second.goto(link);
  await expect(second.locator('#student-exercise')).toHaveValue('dcm-v1-recover-x0');
  await expect(second.locator('#student-code')).toHaveValue(/# shared/);
  await expect(second.locator('#student-completed')).toHaveText('0');
});

for (const [name, path] of [['student', 'worksheets/'], ['instructor', 'worksheets/instructor.html']] as const) {
  test(`the ${name} worksheet renders every lecture exercise, carries the credits, and has no WCAG A/AA violations`, async ({ page }) => {
    await page.goto(path);
    await expect(page.locator('.ws-exercise')).toHaveCount(14);
    await expect(page.locator('.ws-header')).toContainText('Adapted from V. T. Hoang, CIS 5371 lecture notes (FSU).');
    await expect(page.locator('.ws-header a[href="https://cseweb.ucsd.edu/~mihir/teaching.html"]')).toHaveCount(1);
    await expect(page.locator('.ws-solution')).toHaveCount(name === 'instructor' ? 14 : 0);
    await expect(page.locator('.ws-work')).toHaveCount(name === 'instructor' ? 0 : 14);
    await scan(page, `${name} worksheet`);
  });
}
