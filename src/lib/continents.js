// The continents the app covers. `code` is the OECD DAC recipient code for the
// region as a whole; `bounds` ([[west, south], [east, north]]) is the area the
// map fits next to the info panel when the continent is chosen.
//
// The bounds are set by hand rather than computed from the borders, because
// several countries reach far outside their continent (French Guiana and
// Réunion, Svalbard, the Prince Edward Islands, Russia across Siberia).
//   Africa: Cap Vert peninsula to Cape Guardafui, Cape Agulhas to Bizerte.
//   Europe: Iceland to the Urals, Crete and Cyprus to the North Cape.
//   Asia:   the countries in the data set, from Israel to Japan and from
//           Timor-Leste to Kazakhstan (Russia is counted as Europe).
//   America: Latin America and the Caribbean (the OECD region "America" as
//           aid recipients), from Baja California and Guadalupe Island to
//           Cape Horn and Brazil's eastern tip. The United States, Canada and
//           Greenland are not aid recipients and are dimmed with the rest.
/** @typedef {[[number, number], [number, number]]} Bounds */
/** @typedef {{ slug: string, name: string, code: string, bounds: Bounds }} Continent */

/** @type {Continent[]} */
export const CONTINENTS = [
	{
		slug: 'africa',
		name: 'Africa',
		code: 'F',
		bounds: [
			[-17.6, -34.9],
			[51.5, 37.4]
		]
	},
	{
		slug: 'asia',
		name: 'Asia',
		code: 'S',
		bounds: [
			[34.2, -11],
			[146, 55.5]
		]
	},
	{
		slug: 'america',
		name: 'America',
		code: 'A',
		bounds: [
			[-118.5, -56],
			[-34.7, 32.8]
		]
	},
	// Europe last: Norway gives it the least of the four.
	{
		slug: 'europe',
		name: 'Europe',
		code: 'E',
		bounds: [
			[-24.6, 34.5],
			[60, 71.2]
		]
	}
];

/** URL-safe slug, also for names with accents (Türkiye → turkiye). @param {string} name */
export const slugify = (name) =>
	name
		.normalize('NFD')
		.replace(/[̀-ͯ]/g, '')
		.toLowerCase()
		.replace(/[^a-z0-9]+/g, '-')
		.replace(/^-|-$/g, '');
