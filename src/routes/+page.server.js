import { formatMillions } from '#lib/format.js';
import { norwayTotal } from '#lib/server/aid.js';

const given = norwayTotal
	? `${formatMillions(norwayTotal.total)} million USD from ${norwayTotal.firstYear} to ${norwayTotal.lastYear}`
	: 'the amounts';

export const load = () => ({
	title: 'Norwegian aid by country',
	description: `Norway's official development aid on a map: ${given}, by country in Africa, Asia, America and Europe. Based on OECD data.`,
	total: norwayTotal && { total: norwayTotal.total, firstYear: norwayTotal.firstYear, lastYear: norwayTotal.lastYear }
});
