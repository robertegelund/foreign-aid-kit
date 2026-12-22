import { expect, test } from '@playwright/test';
import { hasHorizontalScroll, open, stubMapbox, waitForMap, waitForMapIdle, wcagViolations } from './helpers.js';

const SHOTS = process.env.SCREENSHOT_DIR;

/** @param {import('@playwright/test').Page} page @param {string} name */
const shot = async (page, name) => {
	if (SHOTS) await page.screenshot({ path: `${SHOTS}/${test.info().project.name}-${name}.png` });
};

test.beforeEach(async ({ page }) => {
	await stubMapbox(page);
});

test('front page shows the welcome panel and passes axe', async ({ page }) => {
	await open(page, './');
	await expect(page).toHaveTitle('Norwegian aid by country – Foreign Aid Kit');
	await expect(page.getByRole('heading', { name: 'Foreign Aid Kit', level: 2 })).toBeVisible();
	await expect(page.locator('.paragraph-welcome')).toHaveText(
		"Welcome to Foreign Aid Kit. This kit is made with the purpose of making Norway's foreign aid transactions and foreign aid spending more transparent."
	);
	await expect(page.getByRole('button', { name: 'About Foreign Aid Kit' })).toHaveAttribute('aria-expanded', 'true');
	await waitForMap(page);
	expect(await wcagViolations(page)).toEqual([]);
	expect(await hasHorizontalScroll(page)).toBe(false);
	await shot(page, 'intro');
});

test('choosing Africa with the keyboard shows the Africa totals', async ({ page }) => {
	await open(page, './');
	await page.getByRole('link', { name: 'Africa' }).focus();
	await page.keyboard.press('Enter');
	await expect(page).toHaveURL(/\/continent\/africa$/);
	const heading = page.getByRole('heading', { level: 1, name: 'Africa' });
	await expect(heading).toBeVisible();
	await expect(heading).toBeFocused();
	await expect(page.getByText('26,154 million USD')).toBeVisible();
	await expect(page.getByText('2.78 %')).toBeVisible();
	await expect(page.locator('.total-aid-received')).toHaveText('Aid Received from 1962 to 2024:');
	await waitForMap(page);
	expect(await wcagViolations(page)).toEqual([]);
	await shot(page, 'africa');
});

test('a country can be chosen from the country list with the keyboard only', async ({ page }) => {
	await open(page, './');
	await page.keyboard.press('Tab');
	await expect(page.getByRole('link', { name: 'Skip to main content' })).toBeFocused();
	// Skip link, Home, About, Countries.
	await page.keyboard.press('Tab');
	await page.keyboard.press('Tab');
	await page.keyboard.press('Tab');
	const countriesButton = page.getByRole('button', { name: 'Countries' });
	await expect(countriesButton).toBeFocused();
	await page.keyboard.press('Enter');
	await expect(countriesButton).toHaveAttribute('aria-expanded', 'true');
	const list = page.getByRole('navigation', { name: 'Countries' });
	await expect(list.getByRole('heading', { level: 3 })).toHaveText(['Africa', 'Asia', 'America', 'Europe']);
	await expect(list.getByRole('list', { name: 'Africa' }).getByRole('link')).toHaveCount(51);
	await expect(list.getByRole('list', { name: 'America' }).getByRole('link')).toHaveCount(34);
	await expect(list.getByRole('link')).toHaveCount(170);
	await waitForMap(page);
	expect(await wcagViolations(page)).toEqual([]);
	await shot(page, 'country-list');

	await list.getByRole('link', { name: 'Kenya' }).focus();
	await page.keyboard.press('Enter');
	await expect(page).toHaveURL(/\/country\/kenya$/);
	await expect(page).toHaveTitle('Norwegian aid to Kenya – Foreign Aid Kit');
	await expect(page.getByRole('heading', { level: 1, name: 'Kenya' })).toBeVisible();
	await expect(page.getByText('697 million USD')).toBeVisible();
	await expect(page.getByText('2.66 %')).toBeVisible();
	await expect(page.locator('.total-aid-received')).toHaveText('Aid Received from 1964 to 2024:');
	await expect(page.getByRole('heading', { level: 1, name: 'Kenya' })).toBeFocused();
	await expect(list).toHaveCount(0);
	await expect(page.getByRole('button', { name: 'Countries' })).toHaveAttribute('aria-expanded', 'false');
});

for (const [slug, name, amount, share] of [
	['europe', 'Europe', '5,316 million USD', '3.62 %'],
	['asia', 'Asia', '17,809 million USD', '2.07 %'],
	['america', 'America', '5,776 million USD', '2.40 %']
]) {
	test(`${name} has its own page with totals`, async ({ page }) => {
		await open(page, './');
		await page.getByRole('link', { name }).click();
		await expect(page).toHaveURL(new RegExp(`/continent/${slug}$`));
		await expect(page).toHaveTitle(`Norwegian aid to ${name} – Foreign Aid Kit`);
		await expect(page.getByRole('heading', { level: 1, name })).toBeVisible();
		await expect(page.getByText(amount)).toBeVisible();
		await expect(page.getByText(share)).toBeVisible();
		await expect(page.getByText(`of the world's total aid to ${name} is from Norway`)).toBeVisible();
		await waitForMap(page);
		expect(await wcagViolations(page)).toEqual([]);
		await shot(page, slug);
	});
}

test("European countries compare with Norway's aid to Europe", async ({ page }) => {
	await open(page, './country/ukraine');
	await expect(page.getByText('2,365 million USD')).toBeVisible();
	await expect(page.getByText('44.49 %')).toBeVisible();
	await expect(page.getByText("of Norway's total aid to Europe went to Ukraine")).toBeVisible();
	await open(page, './country/turkiye');
	await expect(page.getByRole('heading', { level: 1, name: 'Türkiye' })).toBeVisible();
	expect(await wcagViolations(page)).toEqual([]);
});

test('closing the welcome panel on the front page shows the continent choice', async ({ page }) => {
	await open(page, './');
	await page.getByRole('button', { name: 'About Foreign Aid Kit' }).click();
	await expect(page.getByRole('heading', { level: 1, name: 'Choose continent' })).toBeVisible();
	await expect(page.getByRole('link', { name: 'Asia' })).toBeVisible();
	expect(await wcagViolations(page)).toEqual([]);
	await shot(page, 'choose-continent');

	// The continent links sit side by side, starting at the left edge of the panel text.
	/** @param {import('@playwright/test').Locator} locator */
	const box = async (locator) => {
		const rect = await locator.boundingBox();
		if (!rect) throw new Error('Element is not visible');
		return rect;
	};
	const boxes = await Promise.all(
		['Africa', 'Asia', 'America', 'Europe'].map((name) => box(page.getByRole('link', { name })))
	);
	const titleTextX = await page.locator('#info-title').evaluate((heading) => {
		const range = document.createRange();
		range.selectNodeContents(heading);
		return range.getBoundingClientRect().x;
	});
	expect(Math.abs(boxes[0].x - titleTextX)).toBeLessThan(2);
	expect(boxes[1].y).toBeCloseTo(boxes[0].y, 0);
	expect(boxes[2].y).toBeCloseTo(boxes[0].y, 0);
	expect(boxes[1].x).toBeGreaterThan(boxes[0].x + boxes[0].width);
});

test('Escape closes the country list and returns focus to its button', async ({ page }) => {
	await open(page, './');
	const countriesButton = page.getByRole('button', { name: 'Countries' });
	await countriesButton.click();
	await expect(page.getByRole('heading', { name: 'Countries' })).toBeFocused();
	await page.keyboard.press('Escape');
	await expect(page.getByRole('navigation', { name: 'Countries' })).toHaveCount(0);
	await expect(countriesButton).toBeFocused();
});

/** On phones the info panel opens collapsed; this opens it. @param {import('@playwright/test').Page} page */
const openSheet = async (page) => {
	const handle = page.getByRole('button', { name: 'Chart and data sources' });
	if (await handle.isVisible()) await handle.click();
};

test('country page works on direct load and passes axe', async ({ page }) => {
	await open(page, './country/kenya');
	await openSheet(page);
	await expect(page.getByRole('heading', { level: 1, name: 'Kenya' })).toBeVisible();
	await waitForMap(page);
	expect(await wcagViolations(page)).toEqual([]);
	expect(await hasHorizontalScroll(page)).toBe(false);

	await page.getByText('Show data table').click();
	const table = page.getByRole('table', { name: /Aid from Norway to Kenya/ });
	await expect(table.getByRole('row', { name: /1964/ })).toBeVisible();
	expect(await wcagViolations(page)).toEqual([]);
	await shot(page, 'kenya');
});

test('countries without OECD data say so', async ({ page }) => {
	await open(page, './country/western-sahara');
	await expect(page.getByText('No OECD-reported aid data is available for Western Sahara.')).toBeVisible();
	expect(await wcagViolations(page)).toEqual([]);
});

test("the front page shows Norway's total aid next to the continent choice", async ({ page }) => {
	await open(page, './');
	// In the welcome panel, shown when the page opens…
	const intro = page.locator('#intro .norway-total');
	await expect(intro.locator('.total-aid-received')).toHaveText('Aid Given by Norway from 1960 to 2024:');
	await expect(intro.locator('.total-aid-amount')).toHaveText('86,776 million USD');
	await shot(page, 'intro-total');
	// …and in the continent panel behind it.
	await page.getByRole('button', { name: 'About Foreign Aid Kit' }).click();
	const panel = page.locator('.panel .norway-total');
	await expect(panel.locator('.total-aid-received')).toHaveText('Aid Given by Norway from 1960 to 2024:');
	await expect(panel.locator('.total-aid-amount')).toHaveText('86,776 million USD');
	await expect(page.getByText('to all developing countries')).toHaveCount(0);
	await expect(page.locator('.panel .source')).toContainText('OECD');
	expect(await wcagViolations(page)).toEqual([]);
	await shot(page, 'front-total');
});

test('small amounts are not rounded down to zero', async ({ page }) => {
	await open(page, './country/oman');
	await expect(page.locator('.total-aid-amount')).toHaveText('0.02 million USD');
	await expect(page.locator('.aid-percentages')).toHaveText('0.00011 %');
});

test('the info panel names its data sources', async ({ page }) => {
	await open(page, './continent/asia');
	await openSheet(page);
	const source = page.locator('#info .source');
	await expect(source).toContainText('retrieved 2026-12-11');
	await expect(source.getByRole('link', { name: /OECD, DAC2A/ })).toHaveAttribute('href', /data-explorer\.oecd\.org/);
	await expect(source.getByRole('link', { name: 'Natural Earth' })).toBeVisible();
	expect(await wcagViolations(page)).toEqual([]);
});

test('clicking a country on the map opens it', async ({ page, isMobile }) => {
	await open(page, './continent/africa');
	await waitForMapIdle(page);
	// Africa is fitted into the part of the map the panel leaves free: left of
	// it on wide screens, so its middle is in Africa; above it on narrow ones,
	// pushed a little right by the toolbar over the empty Atlantic corner.
	const panel = /** @type {{ x: number, y: number }} */ (await page.locator('#info').boundingBox());
	const size = /** @type {{ width: number, height: number }} */ (page.viewportSize());
	const x = isMobile ? size.width * 0.6 : panel.x / 2;
	const y = isMobile ? panel.y / 2 + 40 : size.height / 2;
	if (isMobile) await page.touchscreen.tap(x, y);
	else await page.mouse.click(x, y);
	await expect(page).toHaveURL(/\/country\/[a-z-]+$/);
	await expect(page.getByRole('heading', { level: 1 })).not.toHaveText('Africa');
	await shot(page, 'after-map-click');
});

test('the map canvas has an accessible name and keyboard focus', async ({ page }) => {
	await open(page, './');
	await waitForMap(page);
	const canvas = page.locator('.mapboxgl-canvas');
	await expect(canvas).toHaveAttribute('aria-label', /^Interactive map\./);
	await expect(canvas).toHaveAttribute('tabindex', '0');
});

test('layout reflows at 320 px without horizontal scrolling', async ({ page }) => {
	await page.setViewportSize({ width: 320, height: 640 });
	for (const path of ['./', './country/kenya']) {
		await open(page, path);
		expect(await hasHorizontalScroll(page)).toBe(false);
		expect(await wcagViolations(page)).toEqual([]);
	}
	await shot(page, '320-kenya');
});

test('reduced motion stops the pulsing info icon', async ({ page }) => {
	await page.emulateMedia({ reducedMotion: 'reduce' });
	await open(page, './');
	const animation = await page.locator('.info-icon svg').evaluate((el) => getComputedStyle(el).animationName);
	expect(animation).toBe('none');
});

test('the welcome panel lines up with the toolbar and puts the total right of the continent choice', async ({
	page,
	isMobile
}) => {
	await open(page, './');
	const intro = /** @type {{ x: number, y: number }} */ (await page.locator('#intro').boundingBox());
	const toolbar = /** @type {{ y: number }} */ (await page.locator('.home-info-icons').boundingBox());
	if (!isMobile) expect(Math.round(intro.y)).toBe(Math.round(toolbar.y));
	const choose = /** @type {{ x: number, y: number, width: number }} */ (
		await page.locator('#intro .choose-continent').boundingBox()
	);
	const total = /** @type {{ x: number, y: number }} */ (await page.locator('#intro .intro-total').boundingBox());
	expect(total.x).toBeGreaterThanOrEqual(choose.x + choose.width);
	expect(Math.abs(total.y - choose.y)).toBeLessThan(10);
});

test('info boxes show no scrollbar and fit on common screens', async ({ page }) => {
	/** @param {string} selector */
	const fits = (selector) =>
		page.locator(selector).evaluate((el) => ({
			scrollbar: getComputedStyle(el).scrollbarWidth,
			fits: el.scrollHeight <= el.clientHeight + 1
		}));

	await open(page, './');
	expect(await fits('#intro')).toEqual({ scrollbar: 'none', fits: true });
	await page.getByRole('button', { name: 'About Foreign Aid Kit' }).click();
	expect(await fits('.panel')).toEqual({ scrollbar: 'none', fits: true });

	for (const path of ['./continent/asia', './country/kenya']) {
		await open(page, path);
		await openSheet(page);
		// The sheet slides open, so wait for it.
		await expect.poll(() => fits('#info')).toEqual({ scrollbar: 'none', fits: true });
	}

	// The data table is too long to fit; it scrolls without a scrollbar.
	await page.getByText('Show data table').click();
	const table = page.locator('.table-scroll');
	expect(await table.evaluate((el) => getComputedStyle(el).scrollbarWidth)).toBe('none');
	await shot(page, 'kenya-no-scrollbars');
});

test('on phones the info panel is a bottom sheet that opens and closes by drag, tap and keyboard', async ({
	page,
	isMobile
}) => {
	await open(page, './country/kenya');
	const handle = page.getByRole('button', { name: 'Chart and data sources' });
	if (!isMobile) return expect(handle).toHaveCount(0);

	// Collapsed, the chart and sources are hidden, and the handle is in view.
	await expect(handle).toHaveAttribute('aria-expanded', 'false');
	await expect(page.locator('#info-more')).toBeHidden();
	await expect(handle).toBeInViewport();

	// Keyboard.
	await handle.focus();
	await page.keyboard.press('Enter');
	await expect(handle).toHaveAttribute('aria-expanded', 'true');
	await page.keyboard.press('Space');
	await expect(handle).toHaveAttribute('aria-expanded', 'false');

	// Drag up to open, down to close.
	/** @param {number} dy */
	const drag = async (dy) => {
		const box = /** @type {{ x: number, y: number, width: number, height: number }} */ (await handle.boundingBox());
		const x = box.x + box.width / 2;
		const y = box.y + box.height / 2;
		await handle.dispatchEvent('pointerdown', { pointerId: 1, clientX: x, clientY: y, isPrimary: true });
		await handle.dispatchEvent('pointermove', { pointerId: 1, clientX: x, clientY: y + dy, isPrimary: true });
		await handle.dispatchEvent('pointerup', { pointerId: 1, clientX: x, clientY: y + dy, isPrimary: true });
		await handle.dispatchEvent('click');
	};
	await drag(-150);
	await expect(handle).toHaveAttribute('aria-expanded', 'true');
	await expect(page.getByRole('link', { name: 'Natural Earth' })).toBeInViewport();
	await drag(150);
	await expect(handle).toHaveAttribute('aria-expanded', 'false');
	expect(await wcagViolations(page)).toEqual([]);

	// Another country starts collapsed too, with the handle in view, even though
	// focus moves to its heading.
	await drag(-150);
	await page.getByRole('button', { name: 'Countries' }).click();
	await page.getByRole('link', { name: 'Uganda' }).click();
	await expect(page.getByRole('heading', { level: 1, name: 'Uganda' })).toBeFocused();
	await expect(handle).toHaveAttribute('aria-expanded', 'false');
	await expect(handle).toBeInViewport({ ratio: 1 });
});

test('the country list still scrolls, without a scrollbar', async ({ page }) => {
	await open(page, './');
	await page.getByRole('button', { name: 'Countries' }).click();
	const groups = page.locator('#country-list .groups');
	await expect(groups).toBeVisible();
	expect(await groups.evaluate((el) => getComputedStyle(el).scrollbarWidth)).toBe('none');
	expect(await groups.evaluate((el) => el.scrollHeight > el.clientHeight)).toBe(true);
	// The bottom edge fades out as the cue that there is more.
	await expect(groups).toHaveAttribute('data-fade', 'bottom');
	await groups.hover();
	await page.mouse.wheel(0, 400);
	await expect.poll(() => groups.evaluate((el) => el.scrollTop)).toBeGreaterThan(0);
	await expect(groups).toHaveAttribute('data-fade', /both|top/);
});

test('America has its countries, with Europe last in the lists', async ({ page }) => {
	await open(page, './country/colombia');
	await expect(page.getByRole('heading', { level: 1, name: 'Colombia' })).toBeVisible();
	await expect(page.getByText("of Norway's total aid to America went to Colombia")).toBeVisible();
	await expect(page.locator('#intro')).toHaveCount(0);
	await open(page, './');
	await expect(page.locator('#intro .choose-continent li')).toHaveText(['Africa', 'Asia', 'America', 'Europe']);
	// No OECD figures for Norway's aid to the Bahamas.
	await open(page, './country/bahamas');
	await expect(page.getByText('No OECD-reported aid data is available for Bahamas.')).toBeVisible();
});
