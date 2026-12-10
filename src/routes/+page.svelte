<script>
	import AidSummary from '#lib/components/AidSummary.svelte';

	let { data } = $props();
</script>

<svelte:head>
	<title>Foreign Aid Kit</title>
</svelte:head>

<AidSummary summary={data.summary} />
