import { expect, test } from '@playwright/test';
import { EXTENSION_ATTACK_PYTHON } from '../src/challenge/lecture/solutions';
import { enterChallenge, runChallenge, scheduleChallengeKeys } from './challenge-fixtures';
import { scan } from './gate';

const PY_REPLAY = 'def attack(oracle) -> dict[str, bytes]:\n    message = bytes(16)\n    return {"message": message, "tag": oracle.tag(message)}\n';

for (const width of [1280, 380, 320]) {
  test(`MAC challenge accessible completed rejected retired and error states at ${width}px`, async ({ page }) => {
    test.setTimeout(180_000);
    await page.setViewportSize({ width, height: 900 });
    await enterChallenge(page);
    await scheduleChallengeKeys(page);
    await scan(page, `MAC challenge ${width}px / ready`);
    await page.locator('#student-worked > summary').click();
    await runChallenge(page, EXTENSION_ATTACK_PYTHON, 10);
    await expect(page.locator('#student-trial strong')).toHaveText('FRESH FORGERY ACCEPTED');
    await scan(page, `MAC challenge ${width}px / complete and worked example`);
    await page.locator('#student-code').fill(PY_REPLAY);
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'retired');
    await scan(page, `MAC challenge ${width}px / retired`);
    await page.locator('#student-step').click();
    await expect(page.locator('#student-trial strong')).toHaveText('REPLAY DOES NOT WIN');
    await scan(page, `MAC challenge ${width}px / replay rejection`);
    await page.locator('#student-code').fill('def attack(oracle):\n    return 1\n');
    await page.locator('#student-step').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error');
    await scan(page, `MAC challenge ${width}px / invalid-result error`);
  });
}
