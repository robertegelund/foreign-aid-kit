<script>
	import ContinentLinks from '#lib/components/ContinentLinks.svelte';
</script>

<svelte:head>
	<title>Foreign Aid Kit</title>
</svelte:head>

<section class="panel" aria-labelledby="info-title">
	<h1 class="panel-title" id="info-title" tabindex="-1">Choose continent</h1>
	<ContinentLinks />
</section>

<style>
	section {
		width: min(24rem, calc(100vw - 50px));
		padding-bottom: 1rem;
	}

	/* Line the links up with the heading text (.panel-title has 1em padding). */
	section :global(ul) {
		padding: 0 2.1rem;
	}

	@media (max-width: 760px) {
		section :global(ul) {
			padding: 0 1rem;
		}
	}
</style>
