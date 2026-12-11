<script>
	import { resolve } from '$app/paths';
	import { CONTINENTS } from '#lib/continents.js';

	/** @type {{ labelledby?: string }} */
	let { labelledby } = $props();
</script>

<ul aria-labelledby={labelledby}>
	{#each CONTINENTS as continent (continent.slug)}
		<li><a href={resolve('/continent/[continent]', { continent: continent.slug })}>{continent.name}</a></li>
	{/each}
</ul>

<style>
	ul {
		list-style: none;
		margin: 0;
		padding: 0;
		display: flex;
		flex-wrap: wrap;
		justify-content: flex-start;
		column-gap: 2em;
	}

	a {
		display: inline-block;
		color: greenyellow;
		text-decoration: none;
		padding: 0.3em 0;
		min-height: 44px;
		box-sizing: border-box;
		line-height: calc(44px - 0.6em);
		letter-spacing: 0.05rem;
	}

	/* Underline instead of uppercase on hover: uppercase widens the word and
	   would push the neighbouring links sideways in a horizontal row. */
	a:hover {
		text-decoration: underline;
		text-underline-offset: 0.25em;
	}
</style>
