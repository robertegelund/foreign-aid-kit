// Build-time data layer. Runs only during prerendering (this is a server-only
// module), so the OECD figures end up in the static HTML and no request to the
// OECD API is made from visitors' browsers.
import aid from '#lib/data/aid.json' with { type: 'json' };
import geojsonText from '../../../static/data/africa.geojson?raw';
import { AFRICA_CODE, COUNTRY_OECD_CODES, slugify } from '#lib/countries.js';

/** @typedef {{ year: number, value: number }} Point */

/** @param {[number, number][]} pairs @returns {Point[]} */
const toSeries = (pairs) => pairs.map(([year, value]) => ({ year, value }));

/** @param {Point[]} series */
const sum = (series) => series.reduce((total, point) => total + point.value, 0);

/** @type {{ features: { properties: { name: string }, geometry: { type: string, coordinates: any } }[] }} */
const geojson = JSON.parse(geojsonText);

/**
 * Centre of the bounding box of a country's largest polygon (so Angola is
 * centred on the mainland, not between it and Cabinda).
 * @param {{ type: string, coordinates: any }} geometry
 * @returns {[number, number]}
 */
const centerOf = (geometry) => {
	/** @type {number[][][][]} */
	const polygons = geometry.type === 'Polygon' ? [geometry.coordinates] : geometry.coordinates;
	const ring = polygons
		.map((polygon) => polygon[0])
		.reduce((largest, current) => (current.length > largest.length ? current : largest));
	const lngs = ring.map((p) => p[0]);
	const lats = ring.map((p) => p[1]);
	const round = (/** @type {number} */ n) => Math.round(n * 1000) / 1000;
	return [
		round((Math.min(...lngs) + Math.max(...lngs)) / 2),
		round((Math.min(...lats) + Math.max(...lats)) / 2)
	];
};

/** All countries in the map, sorted by name. */
export const countries = geojson.features
	.map((feature) => ({
		name: feature.properties.name,
		slug: slugify(feature.properties.name),
		center: centerOf(feature.geometry)
	}))
	.sort((a, b) => a.name.localeCompare(b.name, 'en'));

const norway = /** @type {Record<string, [number, number][]>} */ (/** @type {unknown} */ (aid.norway));
const africaSeries = toSeries(norway[AFRICA_CODE]);
const africaTotal = sum(africaSeries);
const firstYear = africaSeries[0].year;
const lastYear = africaSeries[africaSeries.length - 1].year;

// Norway's share of all DAC donors' aid to Africa, over Norway's own year range.
const dacToAfricaInRange = toSeries(/** @type {[number, number][]} */ (/** @type {unknown} */ (aid.dacToAfrica))).filter(
	(point) => point.year >= firstYear && point.year <= lastYear
);

export const africa = {
	name: 'Africa',
	series: africaSeries,
	total: africaTotal,
	firstYear,
	lastYear,
	comparedTo: sum(dacToAfricaInRange)
};

export const fetchedAt = aid.fetchedAt;

/** @param {string} slug */
export const getCountry = (slug) => {
	const country = countries.find((c) => c.slug === slug);
	if (!country) return null;

	const code = /** @type {Record<string, string>} */ (COUNTRY_OECD_CODES)[country.name];
	const pairs = code ? norway[code] : undefined;
	if (!pairs || pairs.length === 0) {
		return { name: country.name, slug, aid: null };
	}

	const series = toSeries(pairs);
	return {
		name: country.name,
		slug,
		aid: {
			series,
			total: sum(series),
			firstYear: series[0].year,
			lastYear: series[series.length - 1].year,
			comparedTo: africaTotal
		}
	};
};
