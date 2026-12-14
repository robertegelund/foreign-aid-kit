<script>
	/** Simple inline icons (replaces the Font Awesome CDN). Decorative: the button or link has the name. */
	/** @type {{ name: 'home' | 'info' | 'list' | 'close' | 'arrow' }} */
	let { name } = $props();
</script>

<svg viewBox="0 0 24 24" width="1em" height="1em" aria-hidden="true" focusable="false">
	{#if name === 'home'}
		<path fill="currentColor" d="M12 2.5 1 12h3.2v9.5h5.6v-6.3h4.4v6.3h5.6V12H23L12 2.5Z" />
	{:else if name === 'info'}
		<circle fill="currentColor" cx="12" cy="4.2" r="2.7" />
		<path fill="currentColor" d="M8.3 9h6.4v10.3h2.1v3.2H7.2v-3.2h2.1v-7.1h-1Z" />
	{:else if name === 'list'}
		<path
			fill="currentColor"
			d="M2 4h3.5v3.5H2Zm6 .5h14V7H8ZM2 10.25h3.5v3.5H2Zm6 .5h14v2.5H8ZM2 16.5h3.5V20H2Zm6 .5h14v2.5H8Z"
		/>
	{:else if name === 'arrow'}
		<path fill="currentColor" d="m12 6.5 9 9-2.1 2.1-6.9-6.9-6.9 6.9L3 15.5Z" />
	{:else}
		<path
			fill="currentColor"
			d="m5.6 3.5 6.4 6.4 6.4-6.4 2.1 2.1-6.4 6.4 6.4 6.4-2.1 2.1-6.4-6.4-6.4 6.4-2.1-2.1 6.4-6.4-6.4-6.4Z"
		/>
	{/if}
</svg>

<style>
	svg {
		display: block;
	}
</style>
