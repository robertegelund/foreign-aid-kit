import { formatMillions } from '#lib/format.js';

/**
 * Page title and search result description for a continent or country.
 * @param {{ name: string, aid: import('./aid.js').Aid | null }} place
 */
export const pageMeta = ({ name, aid }) => ({
	title: `Norwegian aid to ${name}`,
	description: aid
		? `Norway gave ${name} ${formatMillions(aid.total)} million USD in official development aid from ${aid.firstYear} to ${aid.lastYear}. See the amount for each year, based on OECD data.`
		: `There is no OECD-reported Norwegian development aid to ${name}.`
});
