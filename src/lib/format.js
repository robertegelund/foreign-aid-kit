// Number formatting. Small amounts are never rounded to 0: a value that would
// show as 0 at the usual precision is shown with two significant digits
// instead (0.02 million USD, 0.00023, 0.0011 %). Only a true 0 shows as 0.

/** Two significant digits, e.g. 0.00023 or -0.0013. @param {number} value */
const significant = (value) => value.toLocaleString('en-US', { maximumSignificantDigits: 2 });

/**
 * Totals in million USD: whole numbers from 10 upwards (26,154), two
 * significant digits below that (9.4, 0.11, 0.02).
 * @param {number} value million USD
 */
export const formatMillions = (value) =>
	Math.abs(value) >= 10 ? Math.round(value).toLocaleString('en-US') : significant(value);

/** @param {number} part @param {number} total */
export const formatPercentage = (part, total) => {
	const percent = (part * 100) / total;
	const fixed = percent.toFixed(2);
	return `${percent !== 0 && Number(fixed) === 0 ? significant(percent) : fixed} %`;
};

/** Value with up to two decimals, for tables and tooltips. @param {number} value */
export const formatValue = (value) =>
	value !== 0 && Math.abs(value) < 0.005
		? significant(value)
		: value.toLocaleString('en-US', { minimumFractionDigits: 0, maximumFractionDigits: 2 });
