import AxeBuilder from '@axe-core/playwright';

/** A minimal Mapbox style: a plain background, no tiles or labels. */
const STUB_STYLE = {
	version: 8,
	name: 'stub',
	sources: {},
	layers: [{ id: 'background', type: 'background', paint: { 'background-color': '#24402f' } }]
};

/** Answer every Mapbox request locally so the map runs without a real token. @param {import('@playwright/test').Page} page */
export const stubMapbox = async (page) => {
	await page.route(/^https:\/\/([a-z]+\.)?(api|events)\.mapbox\.com\//, (route) => {
		const url = route.request().url();
		if (url.includes('/styles/v1/')) return route.fulfill({ json: STUB_STYLE });
		return route.fulfill({ json: {} });
	});
};

/** WCAG 2.1 A and AA rules only (what Norwegian public sector regulations require). @param {import('@playwright/test').Page} page */
export const wcagViolations = async (page) => {
	const results = await new AxeBuilder({ page })
		.withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
		.analyze();
	return results.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(', ')}`);
};

/** @param {import('@playwright/test').Page} page */
export const waitForMap = (page) => page.locator('[data-testid="map"][data-ready="true"]').waitFor();

/** Wait until the map is ready and the camera has stopped moving. @param {import('@playwright/test').Page} page */
export const waitForMapIdle = async (page) => {
	await waitForMap(page);
	// The selection animation starts right after the layers are ready.
	await page.waitForTimeout(100);
	await page.locator('[data-testid="map"][data-moving="false"]').waitFor();
};

/** @param {import('@playwright/test').Page} page */
export const hasHorizontalScroll = (page) =>
	page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth);

/**
 * Go to a page and wait until the app has hydrated and the map is ready, so
 * that early key presses and clicks are not lost before the handlers exist.
 * @param {import('@playwright/test').Page} page
 * @param {string} path
 */
export const open = async (page, path) => {
	await page.goto(path);
	await waitForMap(page);
};
