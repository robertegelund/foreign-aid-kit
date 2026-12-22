<script>
	import AidSummary from '#lib/components/AidSummary.svelte';

	let { data } = $props();
</script>

<AidSummary summary={data.summary} />
