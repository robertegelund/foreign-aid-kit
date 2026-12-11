import { norwayTotal } from '#lib/server/aid.js';

export const load = () => ({
	total: norwayTotal && { total: norwayTotal.total, firstYear: norwayTotal.firstYear, lastYear: norwayTotal.lastYear }
});
