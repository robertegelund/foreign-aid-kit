import { countryIndex, fetchedAt } from '#lib/server/aid.js';

export const load = () => ({ countries: countryIndex, fetchedAt });
