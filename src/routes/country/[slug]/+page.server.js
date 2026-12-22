import { error } from '@sveltejs/kit';
import { countries, getCountry } from '#lib/server/aid.js';
import { pageMeta } from '#lib/server/meta.js';

export const entries = () => countries.map(({ slug }) => ({ slug }));

export const load = ({ params }) => {
	const country = getCountry(params.slug);
	if (!country) error(404, 'Country not found');

	return {
		...pageMeta(country),
		summary: {
			name: country.name,
			aid: country.aid,
			explanation: `of Norway's total aid to ${country.continentName} went to ${country.name}`,
			chartLabel: `Aid from Norway to ${country.name} (million USD)`
		}
	};
};
