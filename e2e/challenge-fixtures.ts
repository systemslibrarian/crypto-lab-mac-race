import { expect, type Page } from '@playwright/test';
import { boot } from './gate';

export async function enterChallenge(page: Page): Promise<void> {
  await boot(page);
  await page.getByRole('link', { name: 'Attack Challenge: write your own forger', exact: true }).click();
  await expect(page.locator('#attack-challenge')).toBeVisible();
  // The panel opens on the first lecture-note exercise; the original challenge tests use raw CBC-MAC.
  await page.locator('#student-exercise').selectOption('raw');
  // Python is the default language; these tests drive the JavaScript runner.
  // e2e/python.spec.ts and the lecture suite select Python explicitly.
  await useLanguage(page, 'javascript');
}

export async function useLanguage(page: Page, language: 'python' | 'javascript'): Promise<void> {
  await page.locator(`input[name="student-language"][value="${language}"]`).check();
}

/** Parent-only test fixture; student workers retain their own entropy. */
export async function scheduleChallengeKeys(page: Page, successfulPrefix?: number): Promise<void> {
  await page.evaluate((prefix) => {
    const original = crypto.getRandomValues.bind(crypto);
    let game = 0;
    crypto.getRandomValues = ((array: Uint8Array) => {
      original(array);
      if (array instanceof Uint8Array && array.length === 32) {
        // For M=0^128, AES-256 under 03*32 starts 91 (odd), while 00*32
        // starts dc (even). These are fixed OpenSSL-checked test keys.
        array.fill(prefix === undefined || game++ < prefix ? 3 : 0);
      }
      return array;
    }) as typeof crypto.getRandomValues;
  }, successfulPrefix);
}

export async function runChallenge(page: Page, source: string, trials = 20): Promise<void> {
  await page.locator('#student-code').fill(source);
  await page.locator('#student-trials').fill(String(trials));
  await page.locator('#student-run').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete');
}

export function conditionalProgram(action: string): string {
  return `async function attack(oracle) {
    const message = new Uint8Array(16);
    const tag = await oracle.tag(message);
    if ((tag[0] & 1) === 0) { ${action} }
    const forged = new Uint8Array(32);
    forged.set(message);
    for (let i = 0; i < 16; i++) forged[16 + i] = message[i] ^ tag[i];
    return { message: forged, tag };
  }`;
}
