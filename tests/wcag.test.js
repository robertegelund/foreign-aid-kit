import { readFileSync } from 'node:fs';
import { expect, test } from '@playwright/test';
import { slugify } from '../src/lib/continents.js';
import { hasHorizontalScroll, open, stubMapbox, wcagViolations } from './helpers.js';

// WCAG 2.1 AA checks that go beyond the page-by-page tests in app.test.js:
// axe on every page the site builds, visible keyboard focus (2.4.7) and
// text spacing (1.4.12). What axe and these tests cannot judge is listed
// under "Universell utforming" in README.md and needs a manual review.

/** @type {{ features: { properties: { name: string, other?: boolean } }[] }} */
const geojson = JSON.parse(readFileSync(new URL('../static/data/countries.geojson', import.meta.url), 'utf8'));
const countrySlugs = geojson.features.filter((f) => !f.properties.other).map((f) => slugify(f.properties.name));

test.describe('every page passes axe', () => {
	// The content is the same on both viewports; app.test.js covers mobile layouts.
	test.skip(({ isMobile }) => isMobile, 'desktop only');

	const paths = [
		'./',
		...['africa', 'asia', 'america', 'europe'].map((c) => `./continent/${c}`),
		...countrySlugs.map((s) => `./country/${s}`)
	];
	// Batches keep the report short while still running in parallel.
	const size = 20;
	for (let i = 0; i < paths.length; i += size) {
		const batch = paths.slice(i, i + size);
		test(`pages ${i + 1} to ${i + batch.length}`, async ({ page }) => {
			test.setTimeout(120_000);
			// No map here: Mapbox is blocked, so the pages show their text-only fallback.
			await page.route(/mapbox\.com\//, (route) => route.abort());
			/** @type {Record<string, string[]>} */
			const failures = {};
			for (const path of batch) {
				await page.goto(path);
				await page.getByRole('heading').first().waitFor();
				const violations = await wcagViolations(page);
				if (violations.length) failures[path] = violations;
			}
			expect(failures).toEqual({});
		});
	}
});

test('keyboard focus is always visible', async ({ page, isMobile }) => {
	test.skip(isMobile, 'keyboard on desktop');
	await stubMapbox(page);
	await open(page, './country/kenya');
	/** @type {string[]} */
	const hidden = [];
	for (let i = 0; i < 25; i++) {
		await page.keyboard.press('Tab');
		const info = await page.evaluate(() => {
			const el = document.activeElement;
			if (!el || el === document.body) return null;
			const style = getComputedStyle(el);
			const visible =
				(style.outlineStyle !== 'none' && parseFloat(style.outlineWidth) > 0) || style.boxShadow !== 'none';
			return {
				visible,
				label: `${el.tagName.toLowerCase()} "${(el.getAttribute('aria-label') || el.textContent || '').trim().slice(0, 40)}"`
			};
		});
		if (info && !info.visible) hidden.push(info.label);
	}
	expect(hidden).toEqual([]);
});

test('text spacing can be increased without losing content (WCAG 1.4.12)', async ({ page }) => {
	test.setTimeout(60_000);
	await stubMapbox(page);
	for (const path of ['./', './continent/africa', './country/kenya']) {
		await open(page, path);
		await page.addStyleTag({
			content:
				'* { line-height: 1.5 !important; letter-spacing: 0.12em !important; word-spacing: 0.16em !important; } p { margin-bottom: 2em !important; }'
		});
		await expect(
			page
				.getByRole('heading', { level: 1 })
				.or(page.getByRole('heading', { level: 2, name: 'Foreign Aid Kit' }))
				.first()
		).toBeVisible();
		expect(await hasHorizontalScroll(page), `${path} scrolls sideways`).toBe(false);
		// Text that is cut off: an element whose content is wider than its box and hidden.
		const clipped = await page.evaluate(() =>
			[...document.querySelectorAll('h1, h2, h3, p, a, button, dt, dd, li')]
				.filter((el) => {
					const s = getComputedStyle(el);
					// Skip empty elements and visually hidden text for screen readers.
					const text = (el.textContent ?? '').trim();
					const srOnly = el.clientWidth <= 1 || s.clip === 'rect(0px, 0px, 0px, 0px)';
					return (
						text && !srOnly && s.overflowX === 'hidden' && el.scrollWidth > el.clientWidth + 1 && el.checkVisibility()
					);
				})
				.map((el) => (el.textContent ?? '').trim().slice(0, 40))
		);
		expect(clipped, `${path} cuts off text`).toEqual([]);
	}
});
