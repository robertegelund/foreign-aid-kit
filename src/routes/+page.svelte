<script>
	import ContinentLinks from '#lib/components/ContinentLinks.svelte';
	import DataSource from '#lib/components/DataSource.svelte';
	import { formatMillions } from '#lib/format.js';

	let { data } = $props();
</script>

<svelte:head>
	<title>Foreign Aid Kit</title>
</svelte:head>

<section class="panel" aria-labelledby="info-title">
	<div class="columns">
		<div class="choose">
			<h1 class="panel-title" id="info-title" tabindex="-1">Choose continent</h1>
			<ContinentLinks />
		</div>

		{#if data.total}
			<div class="norway-total">
				<p class="total-aid-received">
					<span class="total-aid">Aid Given</span> by Norway from {data.total.firstYear} to {data.total.lastYear}:
				</p>
				<p class="total-aid-amount">{formatMillions(data.total.total)} million USD</p>
				<p class="aid-explanation">to all developing countries</p>
			</div>
		{/if}
	</div>

	<DataSource />
</section>

<style>
	section {
		width: min(46rem, calc(100vw - 50px));
	}

	.columns {
		display: flex;
		flex-wrap: wrap;
		align-items: flex-start;
		justify-content: space-between;
		gap: 0;
	}

	/* Line the links up with the heading text (.panel-title has 1em padding). */
	.choose :global(ul) {
		padding: 0 2.1rem;
	}

	.norway-total {
		padding: 1.6rem 2.1rem 0.5rem;
	}

	.norway-total p {
		margin: 0;
	}

	.total-aid-received {
		padding-bottom: 10px;
	}

	.total-aid {
		color: gold;
	}

	.total-aid-amount {
		color: greenyellow;
		font-size: 1.5rem;
	}

	.aid-explanation {
		font-size: 0.8rem;
		margin-top: 0.4em !important;
	}

	@media (max-width: 760px) {
		.choose :global(ul) {
			padding: 0 1rem;
		}

		.norway-total {
			padding: 0.75rem 1rem 0;
		}
	}
</style>
