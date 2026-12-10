// Fetches Norway's ODA disbursements to Africa from the OECD SDMX API and
// writes them to src/lib/data/aid.json, which the site is prerendered from.
//
// Run with `npm run fetch-data`. The deploy workflow runs it before each build
// and keeps the committed snapshot if the OECD API is unavailable, so visitors
// never depend on the OECD API being up.
//
// Dataset: DAC2A (Aid (ODA) disbursements to countries and regions).
// MEASURE=206 (ODA disbursements), UNIT_MEASURE=USD, PRICE_BASE=V (current prices).
// CSV is used instead of SDMX-JSON: with several recipients, the JSON response
// has duplicate object keys per series, which JSON.parse silently collapses.
import { writeFile } from 'node:fs/promises';
import { AFRICA_CODE, COUNTRY_OECD_CODES } from '../src/lib/countries.js';

const OUTPUT = new URL('../src/lib/data/aid.json', import.meta.url);

/** @param {string} donor @param {string} recipients */
const dacUrl = (donor, recipients) =>
	`https://sdmx.oecd.org/public/rest/data/OECD.DCD.FSD,DSD_DAC2@DF_DAC2A,1.6/${donor}.${recipients}.206.USD.V?format=csvfile`;

/** @param {string} url */
const fetchCsv = async (url) => {
	const response = await fetch(url, { signal: AbortSignal.timeout(60_000) });
	if (!response.ok) throw new Error(`OECD API request failed with status ${response.status}: ${url}`);
	return response.text();
};

/** @param {string} csv @returns {Record<string, [number, number][]>} */
const parseCsv = (csv) => {
	const lines = csv.trim().split(/\r?\n/);
	const header = lines[0].split(',');
	const recipient = header.indexOf('RECIPIENT');
	const year = header.indexOf('TIME_PERIOD');
	const value = header.indexOf('OBS_VALUE');
	if ([recipient, year, value].includes(-1)) throw new Error(`Unexpected CSV header: ${lines[0]}`);

	/** @type {Record<string, [number, number][]>} */
	const byRecipient = {};
	for (const line of lines.slice(1)) {
		const columns = line.split(',');
		(byRecipient[columns[recipient]] ??= []).push([Number(columns[year]), Number(columns[value])]);
	}
	for (const series of Object.values(byRecipient)) series.sort((a, b) => a[0] - b[0]);
	return byRecipient;
};

const recipients = [AFRICA_CODE, ...new Set(Object.values(COUNTRY_OECD_CODES))];
const norway = parseCsv(await fetchCsv(dacUrl('NOR', recipients.join('+'))));
const dacToAfrica = parseCsv(await fetchCsv(dacUrl('DAC', AFRICA_CODE)))[AFRICA_CODE];

if (!norway[AFRICA_CODE]?.length || !dacToAfrica?.length) {
	throw new Error('The OECD response is missing the Africa series; keeping the existing data.');
}

const data = { fetchedAt: new Date().toISOString().slice(0, 10), norway, dacToAfrica };
await writeFile(OUTPUT, JSON.stringify(data) + '\n');
console.log(`Wrote ${Object.keys(norway).length} recipient series to ${OUTPUT.pathname}`);
