import { expect, test } from '@playwright/test';
import { boot } from './gate';

const LABELS = ['Checksum vs MAC', 'HMAC', 'Length extension', 'CBC-MAC', 'CMAC', 'PMAC', 'Poly1305', 'GHASH', 'Compare & timing', 'Challenge'];

test('the ten tabs preserve exhibit state, use roving keyboard focus, and keep Challenge last', async ({ page }) => {
  await boot(page);
  await expect(page.getByRole('tab')).toHaveText(LABELS);
  await page.getByRole('tab', { name: 'HMAC', exact: true }).click();
  await page.locator('#hmac-message').fill('state survives tab changes');
  await page.getByRole('tab', { name: 'HMAC', exact: true }).focus();
  await page.keyboard.press('End');
  await expect(page.getByRole('tab', { name: 'Challenge', exact: true })).toBeFocused();
  await expect(page.locator('#challenge')).toBeVisible();
  await page.keyboard.press('Home');
  await expect(page.getByRole('tab', { name: 'Checksum vs MAC', exact: true })).toBeFocused();
  await page.getByRole('tab', { name: 'HMAC', exact: true }).click();
  await expect(page.locator('#hmac-message')).toHaveValue('state survives tab changes');
});

for (const legacy of ['student-adversary', 'attack-challenge']) {
  test(`legacy #${legacy} redirects to the Challenge tab`, async ({ page }) => {
    await page.goto(`#${legacy}`);
    await expect(page).toHaveURL(/#challenge$/);
    await expect(page.locator('#challenge')).toBeVisible();
    await expect(page.getByRole('tab', { name: 'Challenge', exact: true })).toHaveAttribute('aria-selected', 'true');
  });
}
