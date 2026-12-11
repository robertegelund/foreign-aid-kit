// Build-time data layer. Runs only while prerendering (server-only module), so
// the OECD figures end up in the static HTML and visitors never call the OECD API.
// Everything is computed once when the module loads; lookups are O(1).
import aid from '#lib/data/aid.json' with { type: 'json' };
import geojsonText from '../../../static/data/countries.geojson?raw';
import { CONTINENTS, slugify } from '#lib/continents.js';

/** @typedef {[number, number][]} Pairs */
/** @typedef {{ year: number, value: number }} Point */
/** @typedef {{ series: Point[], total: number, firstYear: number, lastYear: number, comparedTo: number }} Aid */

const norway = /** @type {Record<string, Pairs>} */ (/** @type {unknown} */ (aid.norway));
const dac = /** @type {Record<string, Pairs>} */ (/** @type {unknown} */ (aid.dac));

/**
 * @param {Pairs | undefined} pairs
 * @param {(range: { firstYear: number, lastYear: number }) => number} comparedTo
 * @returns {Aid | null}
 */
const summarize = (pairs, comparedTo) => {
	if (!pairs?.length) return null;
	const series = pairs.map(([year, value]) => ({ year, value }));
	const range = { firstYear: series[0].year, lastYear: series[series.length - 1].year };
	const total = series.reduce((sum, point) => sum + point.value, 0);
	return { series, total, ...range, comparedTo: comparedTo(range) };
};

/**
 * Centre of the bounding box of a country's largest polygon (so Angola is
 * centred on the mainland, not between it and Cabinda).
 * @param {{ type: string, coordinates: any }} geometry
 * @returns {[number, number]}
 */
const centerOf = (geometry) => {
	/** @type {number[][][][]} */
	const polygons = geometry.type === 'Polygon' ? [geometry.coordinates] : geometry.coordinates;
	let ring = polygons[0][0];
	for (const polygon of polygons) if (polygon[0].length > ring.length) ring = polygon[0];
	let [minX, minY, maxX, maxY] = [Infinity, Infinity, -Infinity, -Infinity];
	for (const [x, y] of ring) {
		if (x < minX) minX = x;
		if (x > maxX) maxX = x;
		if (y < minY) minY = y;
		if (y > maxY) maxY = y;
	}
	const round = (/** @type {number} */ n) => Math.round(n * 1000) / 1000;
	return [round((minX + maxX) / 2), round((minY + maxY) / 2)];
};

/** @type {{ features: { properties: { name: string, code: string | null, continent: string, other?: boolean }, geometry: { type: string, coordinates: any } }[] }} */
const geojson = JSON.parse(geojsonText);

/**
 * Every country in the app, sorted by name. Features marked `other` (the rest
 * of the world, only drawn so the map can dim it) are left out.
 */
export const countries = geojson.features
	.filter(({ properties }) => !properties.other)
	.map(({ properties, geometry }) => ({
		name: properties.name,
		slug: slugify(properties.name),
		continent: properties.continent,
		code: properties.code,
		center: centerOf(geometry)
	}))
	.sort((a, b) => a.name.localeCompare(b.name, 'en'));

const continentBySlug = new Map(
	CONTINENTS.map((continent) => [
		continent.slug,
		{
			...continent,
			// Norway's share of what all DAC donors gave the continent, over Norway's own years.
			aid: summarize(norway[continent.code], ({ firstYear, lastYear }) =>
				(dac[continent.code] ?? []).reduce(
					(sum, [year, value]) => (year >= firstYear && year <= lastYear ? sum + value : sum),
					0
				)
			)
		}
	])
);

const countryBySlug = new Map(countries.map((country) => [country.slug, country]));

/** Data for the country list and the map: no aid figures, just what they need. */
export const countryIndex = countries.map(({ name, slug, continent, center }) => ({ name, slug, continent, center }));

export const fetchedAt = aid.fetchedAt;

/** Norway's aid to all developing countries (OECD recipient DPGC), for the front page. */
export const norwayTotal = summarize(norway.DPGC, () => 0);

/** @param {string} slug */
export const getContinent = (slug) => continentBySlug.get(slug) ?? null;

/** @param {string} slug */
export const getCountry = (slug) => {
	const country = countryBySlug.get(slug);
	if (!country) return null;
	const continent = /** @type {NonNullable<ReturnType<typeof getContinent>>} */ (getContinent(country.continent));
	return {
		...country,
		continentName: continent.name,
		aid: country.code ? summarize(norway[country.code], () => continent.aid?.total ?? 0) : null
	};
};
