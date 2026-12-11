import { expect, type Page } from '@playwright/test';
import { boot } from './gate';

export async function enterChallenge(page: Page): Promise<void> {
  await boot(page);
  await page.getByRole('link', { name: '🎯 Challenge — write your own attack in Python and measure it →', exact: true }).click();
  await expect(page.locator('#challenge')).toBeVisible();
  // The panel opens on the first lecture-note exercise; the original challenge tests use raw CBC-MAC.
  await page.locator('#student-exercise').selectOption('raw');
  await expect(page.locator('input[name="student-language"]')).toHaveCount(0);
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
  return `def attack(oracle) -> dict[str, bytes]:
    message = bytes(16)
    tag = oracle.tag(message)
    if tag[0] & 1 == 0:
        ${action}
    return {"message": message + xor(message, tag), "tag": tag}
`;
}
