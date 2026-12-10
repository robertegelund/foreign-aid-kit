<script>
	import AidSummary from '#lib/components/AidSummary.svelte';

	let { data } = $props();
</script>

<svelte:head>
	<title>{data.summary.name} – Foreign Aid Kit</title>
</svelte:head>

<AidSummary summary={data.summary} />
