import { expect, test } from '@playwright/test';
import { open, stubMapbox, waitForMapIdle } from './helpers.js';

// Screenshots of the map views, compared with the baseline images in
// tests/visual.test.js-snapshots. The baselines are made on GitHub's Linux
// runners, since fonts and WebGL differ between machines: after a deliberate
// change to how the map looks, run the "Update screenshots" workflow on the
// branch (see README.md) instead of updating them locally.

test.skip(process.platform !== 'linux', 'the baselines are made on Linux');

test.beforeEach(async ({ page }) => {
	await stubMapbox(page);
});

for (const [name, path] of [
	['front', './'],
	['africa', './continent/africa'],
	['america', './continent/america'],
	['kenya', './country/kenya']
]) {
	test(`${name} looks as before`, async ({ page }) => {
		await open(page, path);
		await waitForMapIdle(page);
		await expect(page).toHaveScreenshot(`${name}.png`, { animations: 'disabled', maxDiffPixelRatio: 0.01 });
	});
}
