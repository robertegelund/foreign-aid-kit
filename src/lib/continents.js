// The continents the app covers. `code` is the OECD DAC recipient code for the
// region as a whole; `view` is where the map flies when the continent is chosen.
/** @typedef {{ slug: string, name: string, code: string, view: { center: [number, number], zoom: number, pitch: number } }} Continent */

/** @type {Continent[]} */
export const CONTINENTS = [
	{ slug: 'africa', name: 'Africa', code: 'F', view: { center: [41.657048, -6.813934], zoom: 3, pitch: 40 } },
	{ slug: 'europe', name: 'Europe', code: 'E', view: { center: [18, 52], zoom: 3, pitch: 40 } },
	{ slug: 'asia', name: 'Asia', code: 'S', view: { center: [88, 32], zoom: 2.3, pitch: 40 } }
];

/** URL-safe slug, also for names with accents (Türkiye → turkiye). @param {string} name */
export const slugify = (name) =>
	name
		.normalize('NFD')
		.replace(/[̀-ͯ]/g, '')
		.toLowerCase()
		.replace(/[^a-z0-9]+/g, '-')
		.replace(/^-|-$/g, '');
