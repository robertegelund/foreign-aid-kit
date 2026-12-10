<script>
	import AidChart from './AidChart.svelte';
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
</script>

<section class="info-panel" id="info" aria-labelledby="info-title">
	<h1 class="info-title" id="info-title" tabindex="-1">{summary.name}</h1>

	{#if summary.aid}
		<div class="info-section">
			<div class="info-section-aid">
				<p class="total-aid-received">
					<span class="total-aid">Aid Received</span> from {summary.aid.firstYear} to {summary.aid
						.lastYear}:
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

		<AidChart series={summary.aid.series} label={summary.chartLabel} />
	{:else}
		<p class="aid-status">No OECD-reported aid data is available for {summary.name}.</p>
	{/if}
</section>

<style>
	.info-panel {
		position: absolute;
		z-index: 1;
		bottom: 50px;
		right: 25px;
		width: min(650px, calc(100vw - 50px));
		max-height: calc(100dvh - 100px);
		overflow-y: auto;
		display: flex;
		flex-direction: column;
		background: rgba(0, 0, 0, 0.8);
		border-radius: 5px;
		box-sizing: border-box;
		padding-bottom: 0.75rem;
	}

	.info-title {
		font-size: 2.1rem;
		margin: 0.67em 0;
		padding: 0 1em;
	}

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

	@media (max-width: 760px) {
		.info-panel {
			right: 0;
			bottom: 0;
			width: 100%;
			max-height: 55dvh;
			border-radius: 5px 5px 0 0;
		}

		.info-title {
			font-size: 1.6rem;
			margin: 0.6em 0 0.3em;
			padding: 0 1rem;
		}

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
