<script>
	import { scrollHint } from '#lib/scroll-hint.js';
	import ContinentLinks from '#lib/components/ContinentLinks.svelte';
	import DataSource from '#lib/components/DataSource.svelte';
	import NorwayTotal from '#lib/components/NorwayTotal.svelte';

	let { data } = $props();
</script>

<svelte:head>
	<title>Foreign Aid Kit</title>
</svelte:head>

<section class="panel scroll-hint" {@attach scrollHint} aria-labelledby="info-title">
	<div class="columns">
		<div class="choose">
			<h1 class="panel-title" id="info-title" tabindex="-1">Choose continent</h1>
			<ContinentLinks />
		</div>

		{#if data.total}
			<div class="total">
				<NorwayTotal total={data.total} />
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

	.total {
		padding: 1.6rem 2.1rem 0.5rem;
	}

	@media (max-width: 760px) {
		.choose :global(ul) {
			padding: 0 1rem;
		}

		.total {
			padding: 0.75rem 1rem 0;
		}
	}
</style>
