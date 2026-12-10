import { africa } from '#lib/server/aid.js';

export const load = () => ({
	summary: {
		name: africa.name,
		aid: africa,
		explanation: "of the world's total aid to Africa is from Norway",
		chartLabel: 'Aid from Norway to Africa (million USD)'
	}
});
