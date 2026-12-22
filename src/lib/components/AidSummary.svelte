<script>
	import { scrollHint } from '#lib/scroll-hint.js';
	import AidChart from './AidChart.svelte';
	import DataSource from './DataSource.svelte';
	import Icon from './Icon.svelte';
	import { formatMillions, formatPercentage } from '#lib/format.js';

	/**
	 * @type {{ summary: {
	 *   name: string,
	 *   aid: { series: { year: number, value: number }[], total: number, firstYear: number, lastYear: number, comparedTo: number } | null,
	 *   explanation: string,
	 *   chartLabel: string
	 * } }}
	 */
	let { summary } = $props();

	// On phones the panel is a bottom sheet: collapsed, it shows the part above
	// the chart. Drag the handle, or press it (keyboard, tap), to open or close it.
	// CSS decides what is a phone, so the prerendered page has its final layout
	// from the first paint and does not shift when the script starts.
	// Every new country or continent starts collapsed (a derived can be set; it resets when summary changes).
	let open = $derived(!summary);
	/** @type {number | null} */
	let dragHeight = $state(null);
	// Collapsed, the rest is hidden at once (not shrunk by an animation), so the
	// map is fitted to the final size of the panel. While dragging, it shows.
	const collapsed = $derived(!open && dragHeight === null);
	/** @type {HTMLElement} */
	let panel;
	/** @type {HTMLElement} */
	let peek;
	let start = { y: 0, height: 0, min: 0, max: 0 };
	let dragged = false;

	/** @param {PointerEvent & { currentTarget: HTMLElement }} event */
	const onpointerdown = (event) => {
		event.currentTarget.setPointerCapture(event.pointerId);
		const max = Math.min(panel.scrollHeight, innerHeight * 0.6); // 60dvh, as .panel in app.css
		start = { y: event.clientY, height: panel.offsetHeight, min: peek.offsetHeight, max };
		dragged = false;
	};

	/** @param {PointerEvent & { currentTarget: HTMLElement }} event */
	const onpointermove = (event) => {
		if (!event.currentTarget.hasPointerCapture(event.pointerId)) return;
		const dy = event.clientY - start.y;
		dragged ||= Math.abs(dy) > 5;
		if (dragged) dragHeight = Math.min(Math.max(start.height - dy, start.min), start.max);
	};

	/** @param {PointerEvent} event */
	const onpointerup = (event) => {
		if (dragged) open = event.clientY < start.y;
		dragHeight = null;
	};

	// A drag ends with a click too; only a plain tap or key press toggles.
	const onclick = () => {
		if (!dragged) open = !open;
		dragged = false;
	};
</script>

<section
	class="panel scroll-hint"
	class:dragging={dragHeight !== null}
	style:max-height={dragHeight === null ? null : `${dragHeight}px`}
	bind:this={panel}
	{@attach scrollHint}
	id="info"
	aria-labelledby="info-title"
>
	<div bind:this={peek}>
		<button
			type="button"
			class="handle"
			class:open
			aria-label="Chart and data sources"
			aria-expanded={open}
			aria-controls="info-more"
			{onpointerdown}
			{onpointermove}
			{onpointerup}
			onpointercancel={() => (dragHeight = null)}
			{onclick}
		>
			<Icon name="arrow" />
		</button>
		<h1 class="panel-title" id="info-title" tabindex="-1">{summary.name}</h1>

		{#if summary.aid}
			<div class="info-section">
				<div class="info-section-aid">
					<p class="total-aid-received">
						<span class="total-aid">Aid Received</span> from {summary.aid.firstYear} to {summary.aid.lastYear}:
					</p>
					<p class="total-aid-amount">{formatMillions(summary.aid.total)} million USD</p>
				</div>
				<div class="relative-section">
					<p class="aid-percentages">
						{formatPercentage(summary.aid.total, summary.aid.comparedTo)}
					</p>
					<p class="aid-explanation">{summary.explanation}</p>
				</div>
			</div>
		{:else}
			<p class="aid-status">No OECD-reported aid data is available for {summary.name}.</p>
		{/if}
	</div>

	<div id="info-more" class:collapsed>
		{#if summary.aid}
			<AidChart series={summary.aid.series} label={summary.chartLabel} />
		{/if}
		<DataSource />
	</div>
</section>

<style>
	.info-section {
		display: flex;
		justify-content: space-between;
		gap: 1em 5em;
		padding: 0.5em 4em;
	}

	.info-section-aid {
		display: flex;
		flex-direction: column;
		margin-bottom: 1.5em;
		flex-shrink: 0;
	}

	.total-aid-received {
		padding: 0 0 15px 0;
	}

	.total-aid {
		color: gold;
	}

	.total-aid-amount {
		color: greenyellow;
		font-size: 1.5rem;
	}

	.relative-section {
		display: flex;
		flex-direction: column;
		flex: 1;
		min-width: 0;
	}

	.aid-percentages {
		font-size: 2.6rem;
		margin: 0;
	}

	.aid-explanation {
		font-size: 0.8rem;
		margin-top: 0.5em;
	}

	.aid-status {
		margin: 0 2em 1.5em;
		padding: 0.8rem 1rem;
		background-color: rgba(0, 0, 0, 0.9);
		line-height: 1.5rem;
		letter-spacing: 0.05rem;
		text-align: center;
		font-size: 0.9rem;
	}

	/* The narrower panel on medium screens stacks the total and the share. */
	@media (min-width: 761px) and (max-width: 1280px) {
		.info-section {
			flex-direction: column;
			gap: 0.75em;
			padding: 0.5em 2.1rem;
		}

		.info-section-aid {
			margin-bottom: 0;
		}
	}

	.handle {
		display: none;
		place-items: center;
		width: 100%;
		height: 2.25rem;
		padding: 0;
		font-size: 1.5rem;
		color: white;
		background: none;
		border: none;
		cursor: grab;
		touch-action: none;
	}

	.handle :global(svg),
	.panel {
		transition:
			transform 0.2s,
			max-height 0.2s;
	}

	.handle.open :global(svg) {
		transform: rotate(180deg);
	}

	.panel.dragging {
		transition: none;
	}

	@media (prefers-reduced-motion: reduce) {
		.handle :global(svg),
		.panel {
			transition: none;
		}
	}

	/* Without JavaScript the sheet cannot be opened, so everything shows. */
	@media (max-width: 760px) and (scripting: enabled) {
		.handle {
			display: grid;
		}

		.collapsed {
			display: none;
		}
	}

	@media (max-width: 760px) {
		.info-section {
			flex-direction: column;
			gap: 0.75em;
			padding: 0.5em 1rem;
		}

		.info-section-aid {
			margin-bottom: 0;
		}

		.aid-percentages {
			font-size: 2rem;
		}

		.aid-status {
			margin: 0 1rem 1rem;
		}
	}
</style>
