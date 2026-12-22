import { expect, test } from '@playwright/test';
import { slugify } from '../src/lib/continents.js';
import { open, stubMapbox } from './helpers.js';

const SITE = 'https://robertegelund.github.io/foreign-aid-kit';

test('every page is linked from the front page, has its own title and stays out of search engines', async ({
	request,
	isMobile
}) => {
	test.skip(isMobile, 'the HTML is the same on both viewports');
	/** What a crawler sees: the HTML as served, without running scripts. @param {string} path */
	const html = async (path) => {
		const response = await request.get(path);
		expect(response.status(), path).toBe(200);
		return response.text();
	};
	const front = await html('./');
	const paths = [...new Set(front.match(/(?<=href="\.\/)(?:country|continent)\/[a-z-]+(?=")/g))];
	expect(paths).toHaveLength(174);
	expect(paths).toContain(`country/${slugify('Türkiye')}`);

	const titles = new Set();
	const descriptions = new Set();
	for (const path of ['', ...paths]) {
		const page = path ? await html(`./${path}`) : front;
		// Remove this line when the site should be searchable (see README.md).
		expect(page, path).toContain('<meta name="robots" content="noindex" />');
		expect(page, path).toContain(`<link rel="canonical" href="${SITE}/${path}"`);
		titles.add(page.match(/<title>(.+?)<\/title>/)?.[1]);
		descriptions.add(page.match(/<meta name="description" content="(.+?)"/)?.[1]);
	}
	expect(titles.size).toBe(175);
	expect(descriptions.size).toBe(175);
});

// 0.1 is the limit for a good Cumulative Layout Shift (https://web.dev/articles/cls).
// Well below it, so a panel that moves when the script starts is caught.
for (const path of ['./', './continent/africa', './country/kenya']) {
	test(`${path} does not shift while loading`, async ({ page }) => {
		await stubMapbox(page);
		await page.setViewportSize({ width: page.viewportSize()?.width ?? 1280, height: 720 });
		await open(page, path);
		const shift = await page.evaluate(
			() =>
				new Promise((resolve) => {
					new PerformanceObserver((list) =>
						resolve(list.getEntries().reduce((sum, entry) => sum + /** @type {any} */ (entry).value, 0))
					).observe({ type: 'layout-shift', buffered: true });
					// No entries means no shift.
					setTimeout(() => resolve(0), 500);
				})
		);
		expect(shift).toBeLessThan(0.02);
	});
}
