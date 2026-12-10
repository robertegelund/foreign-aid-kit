/** @param {number} value million USD */
export const formatMillions = (value) => Math.round(value).toLocaleString('en-US');

/** @param {number} part @param {number} total */
export const formatPercentage = (part, total) => `${((part * 100) / total).toFixed(2)} %`;

/** Value with up to two decimals, for tables and tooltips. @param {number} value */
export const formatValue = (value) =>
	value.toLocaleString('en-US', { minimumFractionDigits: 0, maximumFractionDigits: 2 });
