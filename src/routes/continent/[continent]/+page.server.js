import { error } from '@sveltejs/kit';
import { CONTINENTS } from '#lib/continents.js';
import { getContinent } from '#lib/server/aid.js';
import { pageMeta } from '#lib/server/meta.js';

export const entries = () => CONTINENTS.map(({ slug }) => ({ continent: slug }));

export const load = ({ params }) => {
	const continent = getContinent(params.continent);
	if (!continent) error(404, 'Continent not found');

	return {
		...pageMeta(continent),
		summary: {
			name: continent.name,
			aid: continent.aid,
			explanation: `of the world's total aid to ${continent.name} is from Norway`,
			chartLabel: `Aid from Norway to ${continent.name} (million USD)`
		}
	};
};
