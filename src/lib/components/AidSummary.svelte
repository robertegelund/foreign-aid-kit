<script>
	import { page } from '$app/state';
	import AidChart from './AidChart.svelte';
	import { formatMillions, formatPercentage } from '#lib/format.js';

	const OECD_DAC2A =
		'https://data-explorer.oecd.org/vis?df[ds]=dsDisseminateFinalDMZ&df[id]=DSD_DAC2%40DF_DAC2A&df[ag]=OECD.DCD.FSD';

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

<section class="panel" id="info" aria-labelledby="info-title">
	<h1 class="panel-title" id="info-title" tabindex="-1">{summary.name}</h1>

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

	<p class="source">
		Source: <a href={OECD_DAC2A}>OECD, DAC2A: Aid (ODA) disbursements to countries and regions</a>, current
		USD, retrieved {page.data.fetchedAt}. Country borders:
		<a href="https://www.naturalearthdata.com/">Natural Earth</a>.
	</p>
</section>

<style>
	.source {
		margin: 0;
		padding: 0.75em 2.1rem 1em;
		font-size: 0.8rem;
		line-height: 1.4;
		color: #d0d0d0;
	}

	.source a {
		color: inherit;
		text-decoration: underline;
		text-underline-offset: 0.15em;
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

	@media (max-width: 760px) {
		.source {
			padding: 0.75em 1rem 1em;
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
