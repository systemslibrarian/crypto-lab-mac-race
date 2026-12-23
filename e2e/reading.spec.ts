import { expect, test } from '@playwright/test';
import { boot } from './gate';

/** Further reading on the lecture-note cards (src/challenge/lecture/reading.ts). */
const WITH_READING = ['cbc-mac-variable', 'ecbc-same-key', 'ecbc-zero-padding', 'etm-same-key', 'etm-iv-unauthenticated', 'dcm-v1-splice'];

for (const id of WITH_READING) {
  test(`${id}: the card cites its paper and links the DOI`, async ({ page }) => {
    await boot(page);
    await page.getByRole('link', { name: '🎯 Challenge — write your own attack in Python and measure it →', exact: true }).click();
    await page.locator('#student-exercise').selectOption(id);
    await expect(page.locator('#challenge .student-card-links a[href^="https://doi.org/"]').first()).toBeVisible();
    await expect(page.locator('#challenge').getByText(/^Read: /).first()).toBeVisible();
  });
}

test('the worksheet prints each DOI and closes with the further-reading list', async ({ page }) => {
  await page.goto('worksheets/');
  await expect(page.locator('#ws-cbc-mac-variable .ws-doi')).toHaveText('doi:10.1006/jcss.1999.1694');
  const reading = page.locator('.ws-reading');
  await expect(reading.getByRole('heading', { name: 'Further reading' })).toBeVisible();
  await expect(reading.locator('.ws-doi')).toHaveText([
    'doi:10.1006/jcss.1999.1694',
    'doi:10.1007/3-540-44598-6_12',
    'doi:10.1007/978-3-540-39887-5_11',
    'doi:10.1007/s00145-008-9026-x',
    'doi:10.1007/3-540-44987-6_32',
  ]);
});

test('the page has a visible further-reading section listing every paper with its DOI', async ({ page }) => {
  await boot(page);
  // Generated from src/reading.json (src/further-reading.ts on the page, scripts/reading-sync.mjs in the README).
  const section = page.locator('#further-reading');
  await expect(section.getByRole('heading', { name: 'Further reading', exact: true })).toBeVisible();
  await expect(section.locator('a[href^="https://doi.org/"]')).toHaveText([
    'doi:10.1007/3-540-68697-5_1',
    'doi:10.1006/jcss.1999.1694',
    'doi:10.1007/3-540-44598-6_12',
    'doi:10.1007/978-3-540-39887-5_11',
    'doi:10.1007/978-3-540-85174-5_9',
    'doi:10.1109/sp.2013.42',
    'doi:10.1007/s00145-008-9026-x',
    'doi:10.1007/3-540-44987-6_32',
  ]);
  await expect(section.locator('li').nth(2)).toContainText('M3, M5');
});
