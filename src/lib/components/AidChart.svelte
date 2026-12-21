<script>
	import { MediaQuery } from 'svelte/reactivity';
	import { NARROW_QUERY } from '#lib/constants.js';
	import { scrollHint } from '#lib/scroll-hint.js';
	import { formatValue } from '#lib/format.js';

	/** @type {{ series: { year: number, value: number }[], label: string }} */
	let { series, label } = $props();

	const uid = $props.id();
	// A lower chart on small screens, so the whole panel fits without scrolling.
	const narrow = new MediaQuery(NARROW_QUERY);
	let windowHeight = $state(800);
	const height = $derived(narrow.current ? 120 : windowHeight < 760 ? 130 : 180);
	const margin = { top: 12, right: 25, bottom: 28, left: 44 };

	// Server rendering has no layout, so start from a typical panel width.
	let width = $state(600);
	/** @type {number | null} */
	let active = $state(null);

	/** Round a raw step up to 1, 2, 2.5 or 5 × 10^n. @param {number} raw */
	const niceStep = (raw) => {
		const power = 10 ** Math.floor(Math.log10(raw));
		const fraction = raw / power;
		const nice = fraction <= 1 ? 1 : fraction <= 2 ? 2 : fraction <= 2.5 ? 2.5 : fraction <= 5 ? 5 : 10;
		return nice * power;
	};

	const yScale = $derived.by(() => {
		const values = series.map((p) => p.value);
		const maxValue = Math.max(...values, 0);
		const minValue = Math.min(...values, 0);
		const step = niceStep(((maxValue - minValue) * 1.1) / 4 || 1);
		// Tiny negative values (repayments) would otherwise add a whole empty band below zero.
		const min = minValue < -0.02 * maxValue ? Math.floor(minValue / step) * step : 0;
		const max = Math.max(Math.ceil((maxValue * 1.1) / step) * step, step);
		const ticks = [];
		for (let t = min; t <= max + step / 2; t += step) ticks.push(Math.round(t * 1e6) / 1e6);
		return { min, max, ticks };
	});

	const firstYear = $derived(series[0].year);
	const lastYear = $derived(series[series.length - 1].year);
	const innerWidth = $derived(Math.max(width - margin.left - margin.right, 10));
	const innerHeight = $derived(height - margin.top - margin.bottom);

	/** @param {number} year */
	const x = (year) =>
		margin.left +
		(lastYear === firstYear ? innerWidth / 2 : ((year - firstYear) / (lastYear - firstYear)) * innerWidth);
	/** @param {number} value */
	const y = (value) => margin.top + innerHeight - ((value - yScale.min) / (yScale.max - yScale.min)) * innerHeight;

	// Year labels at least ~44px apart.
	const yearTicks = $derived.by(() => {
		const span = Math.max(lastYear - firstYear, 1);
		const step = [1, 2, 5, 10, 20, 50].find((s) => (innerWidth / span) * s >= 44) ?? 50;
		const start = Math.ceil(firstYear / step) * step;
		const ticks = [];
		for (let year = start; year <= lastYear; year += step) ticks.push(year);
		return ticks;
	});

	// Screen positions, computed once per size change and shared by the line,
	// the markers and the tooltip.
	const points = $derived(series.map((p) => ({ ...p, px: x(p.year), py: y(p.value) })));

	const path = $derived(points.map((p, i) => `${i === 0 ? 'M' : 'L'}${p.px.toFixed(1)},${p.py.toFixed(1)}`).join(''));

	/** @param {number} value */
	const tickLabel = (value) => (Math.abs(value) >= 1000 ? `${formatValue(value / 1000)}k` : formatValue(value));

	const peak = $derived(series.reduce((best, p) => (p.value > best.value ? p : best), series[0]));
	const latest = $derived(series[series.length - 1]);
	const description = $derived(
		`Line chart from ${firstYear} to ${lastYear}. Highest: ${formatValue(peak.value)} million USD in ${peak.year}. ` +
			`Latest: ${formatValue(latest.value)} million USD in ${latest.year}. The data table below has all values.`
	);

	/** @param {PointerEvent} event */
	const onPointerMove = (event) => {
		const svg = /** @type {SVGSVGElement} */ (event.currentTarget);
		const rect = svg.getBoundingClientRect();
		const px = ((event.clientX - rect.left) / rect.width) * width;
		// Points are sorted by year, so binary-search for the nearest one: O(log n) per move.
		let lo = 0;
		let hi = points.length - 1;
		while (lo < hi) {
			const mid = (lo + hi) >> 1;
			if (points[mid].px < px) lo = mid + 1;
			else hi = mid;
		}
		active = lo > 0 && px - points[lo - 1].px < points[lo].px - px ? lo - 1 : lo;
	};

	const tooltip = $derived.by(() => {
		if (active === null) return null;
		const point = points[active];
		if (!point) return null;
		const text = `${point.year}: ${formatValue(point.value)} million USD`;
		const boxWidth = text.length * 6.6 + 16;
		const { px, py } = point;
		const left = Math.min(Math.max(px - boxWidth / 2, 0), width - boxWidth);
		const top = py - 38 < 0 ? py + 10 : py - 38;
		return { point, text, boxWidth, px, py, left, top };
	});
</script>

<svelte:window bind:innerHeight={windowHeight} />

<figure class="chart" aria-labelledby="{uid}-caption">
	<figcaption class="visually-hidden" id="{uid}-caption">{label}</figcaption>
	<div class="plot" bind:clientWidth={width}>
		<svg
			{width}
			{height}
			viewBox="0 0 {width} {height}"
			role="img"
			aria-labelledby="{uid}-title"
			aria-describedby="{uid}-desc"
			onpointermove={onPointerMove}
			onpointerleave={() => (active = null)}
		>
			<title id="{uid}-title">{label}</title>
			<desc id="{uid}-desc">{description}</desc>

			{#each yScale.ticks as tick (tick)}
				<line class="grid" x1={margin.left} x2={width - margin.right} y1={y(tick)} y2={y(tick)} />
				<text class="axis-label" x={margin.left - 8} y={y(tick)} text-anchor="end" dominant-baseline="middle">
					{tickLabel(tick)}
				</text>
			{/each}

			{#each yearTicks as year (year)}
				<text class="axis-label" x={x(year)} y={height - 8} text-anchor="middle">{year}</text>
			{/each}

			<path class="line" d={path} />
			{#each points as point (point.year)}
				<circle class="marker" cx={point.px} cy={point.py} r="3" />
			{/each}

			{#if tooltip}
				<g class="tooltip" aria-hidden="true">
					<circle class="marker-active" cx={tooltip.px} cy={tooltip.py} r="5" />
					<rect x={tooltip.left} y={tooltip.top} width={tooltip.boxWidth} height="26" rx="3" />
					<text x={tooltip.left + tooltip.boxWidth / 2} y={tooltip.top + 17} text-anchor="middle">
						{tooltip.text}
					</text>
				</g>
			{/if}
		</svg>
	</div>

	<details class="data-table">
		<summary>Show data table</summary>
		<!-- svelte-ignore a11y_no_noninteractive_tabindex (scrollable regions must be keyboard reachable) -->
		<div
			class="table-scroll scroll-hint"
			{@attach scrollHint}
			tabindex="0"
			role="region"
			aria-label="Data table: {label}"
		>
			<table>
				<caption>{label}</caption>
				<thead>
					<tr>
						<th scope="col">Year</th>
						<th scope="col">Aid (million USD)</th>
					</tr>
				</thead>
				<tbody>
					{#each series as point (point.year)}
						<tr>
							<th scope="row">{point.year}</th>
							<td>{formatValue(point.value)}</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
	</details>
</figure>

<style>
	.chart {
		margin: 0;
		padding: 0 0 0 0.5rem;
	}

	.plot {
		width: 100%;
	}

	svg {
		display: block;
		overflow: visible;
		touch-action: pan-y;
	}

	.grid {
		stroke: rgba(230, 230, 230, 0.6);
		stroke-width: 1;
	}

	.axis-label {
		fill: white;
		font-size: 11px;
	}

	.line {
		fill: none;
		stroke: gold;
		stroke-width: 2;
	}

	.marker {
		fill: gold;
	}

	.marker-active {
		fill: gold;
		stroke: white;
		stroke-width: 2;
	}

	.tooltip rect {
		fill: rgba(0, 0, 0, 0.9);
		stroke: gold;
	}

	.tooltip text {
		fill: white;
		font-size: 12px;
	}

	.data-table {
		margin: 0.25rem 1.5rem 0 0;
		font-size: 0.9rem;
	}

	.data-table summary {
		cursor: pointer;
		color: gold;
		padding: 0.5rem 0;
		width: fit-content;
	}

	.table-scroll {
		max-height: 12rem;
		overflow-y: auto;
	}

	table {
		border-collapse: collapse;
		width: 100%;
	}

	caption {
		text-align: left;
		padding-bottom: 0.4rem;
		font-size: 0.8rem;
	}

	th,
	td {
		text-align: right;
		padding: 0.2rem 0.6rem;
		border-bottom: 1px solid rgba(255, 255, 255, 0.2);
		font-weight: 300;
	}

	th[scope='col'] {
		font-weight: 600;
	}

	th[scope='col']:first-child,
	th[scope='row'] {
		text-align: left;
	}
</style>
