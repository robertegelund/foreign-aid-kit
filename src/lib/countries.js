// Maps the country names used in static/data/africa.geojson to their OECD DAC
// recipient (ISO3) codes. Western Sahara and Somaliland have no entry:
// neither is tracked as a distinct ODA recipient by the OECD.
export const COUNTRY_OECD_CODES = {
	Algeria: 'DZA',
	Angola: 'AGO',
	Benin: 'BEN',
	Botswana: 'BWA',
	'Burkina Faso': 'BFA',
	Burundi: 'BDI',
	Cameroon: 'CMR',
	'Central African Republic': 'CAF',
	Chad: 'TCD',
	'Democratic Republic of Congo': 'COD',
	Djibouti: 'DJI',
	Egypt: 'EGY',
	'Equatorial Guinea': 'GNQ',
	Eritrea: 'ERI',
	Eswatini: 'SWZ',
	Ethiopia: 'ETH',
	Gabon: 'GAB',
	Gambia: 'GMB',
	Ghana: 'GHA',
	Guinea: 'GIN',
	'Guinea-Bissau': 'GNB',
	'Ivory Coast': 'CIV',
	Kenya: 'KEN',
	Lesotho: 'LSO',
	Liberia: 'LBR',
	Libya: 'LBY',
	Madagascar: 'MDG',
	Malawi: 'MWI',
	Mali: 'MLI',
	Mauritania: 'MRT',
	Morocco: 'MAR',
	Mozambique: 'MOZ',
	Namibia: 'NAM',
	Niger: 'NER',
	Nigeria: 'NGA',
	'Republic of Congo': 'COG',
	Rwanda: 'RWA',
	Senegal: 'SEN',
	'Sierra Leone': 'SLE',
	Somalia: 'SOM',
	'South Africa': 'ZAF',
	'South Sudan': 'SSD',
	Sudan: 'SDN',
	Tanzania: 'TZA',
	Togo: 'TGO',
	Tunisia: 'TUN',
	Uganda: 'UGA',
	Zambia: 'ZMB',
	Zimbabwe: 'ZWE'
};

/** OECD recipient code for the Africa region as a whole. */
export const AFRICA_CODE = 'F';

/** @param {string} name */
export const slugify = (name) =>
	name
		.toLowerCase()
		.replace(/[^a-z0-9]+/g, '-')
		.replace(/^-|-$/g, '');
