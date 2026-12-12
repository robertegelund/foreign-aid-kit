import { readFileSync } from 'node:fs';
import { expect, test } from '@playwright/test';
import { CONTINENTS, slugify } from '../src/lib/continents.js';

// Checks the committed data files that every page is built from, so a bad
// OECD snapshot or a broken edit of the country borders fails in CI and not
// on the live site.

/** @type {{ fetchedAt: string, norway: Record<string, [number, number][]>, dac: Record<string, [number, number][]> }} */
const aid = JSON.parse(readFileSync(new URL('../src/lib/data/aid.json', import.meta.url), 'utf8'));
/** @type {{ features: { properties: { name: string, code?: string, continent?: string, other?: boolean } }[] }} */
const geojson = JSON.parse(readFileSync(new URL('../static/data/countries.geojson', import.meta.url), 'utf8'));

const regionCodes = CONTINENTS.map((c) => c.code);
const recipients = geojson.features.map((f) => f.properties).filter((p) => !p.other);

test('the OECD snapshot has a fetch date and every region series', () => {
	expect(aid.fetchedAt).toMatch(/^\d{4}-\d{2}-\d{2}$/);
	for (const code of [...regionCodes, 'DPGC']) expect(aid.norway, `norway.${code}`).toHaveProperty(code);
	for (const code of regionCodes) expect(aid.dac, `dac.${code}`).toHaveProperty(code);
});

test('every series is a list of [year, amount] in rising year order', () => {
	for (const [group, series] of Object.entries({ norway: aid.norway, dac: aid.dac })) {
		for (const [code, rows] of Object.entries(series)) {
			// A country may have no rows (Bahamas and Montserrat get no aid from Norway), a region may not.
			if (regionCodes.includes(code) || code === 'DPGC')
				expect(rows.length, `${group}.${code} is empty`).toBeGreaterThan(0);
			rows.forEach(([year, amount], i) => {
				expect(Number.isInteger(year) && year >= 1960 && year <= 2100, `${group}.${code} year ${year}`).toBe(true);
				expect(Number.isFinite(amount), `${group}.${code} ${year} amount`).toBe(true);
				if (i > 0) expect(year, `${group}.${code} years out of order`).toBeGreaterThan(rows[i - 1][0]);
			});
		}
	}
});

test('every recipient country has a known continent and a unique page', () => {
	const continents = new Set(CONTINENTS.map((c) => c.slug));
	for (const p of recipients) expect(continents.has(p.continent ?? ''), `${p.name}: ${p.continent}`).toBe(true);

	const slugs = recipients.map((p) => slugify(p.name));
	expect(slugs.filter((s, i) => slugs.indexOf(s) !== i)).toEqual([]);

	const codes = recipients.map((p) => p.code).filter(Boolean);
	expect(codes.filter((c, i) => codes.indexOf(c) !== i)).toEqual([]);
});

test('every country in the snapshot is on the map', () => {
	const onMap = new Set(recipients.map((p) => p.code));
	const missing = Object.keys(aid.norway).filter((c) => !regionCodes.includes(c) && c !== 'DPGC' && !onMap.has(c));
	expect(missing).toEqual([]);
});
