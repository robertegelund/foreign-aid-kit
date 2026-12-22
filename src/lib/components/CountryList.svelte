<script>
	import { scrollHint } from '#lib/scroll-hint.js';
	import { resolve } from '$app/paths';
	import { CONTINENTS } from '#lib/continents.js';
	import Icon from './Icon.svelte';

	/**
	 * @type {{
	 *   countries: { name: string, slug: string, continent: string }[],
	 *   selected: string | null,
	 *   hidden: boolean,
	 *   onClose: () => void
	 * }}
	 */
	let { countries, selected, hidden, onClose } = $props();

	// One pass over the (already sorted) countries, grouped in continent order.
	const groups = $derived.by(() => {
		/** @type {Map<string, typeof countries>} */
		const byContinent = new Map(CONTINENTS.map((c) => [c.slug, []]));
		for (const country of countries) byContinent.get(country.continent)?.push(country);
		return CONTINENTS.map((c) => ({ ...c, countries: byContinent.get(c.slug) ?? [] }));
	});
</script>

<nav class="country-list" id="country-list" {hidden} aria-labelledby="country-list-title">
	<div class="header">
		<h2 id="country-list-title" tabindex="-1">Countries</h2>
		<button type="button" class="close" onclick={onClose} aria-label="Close country list">
			<Icon name="close" />
		</button>
	</div>
	<div class="groups scroll-hint" {@attach scrollHint}>
		{#each groups as group (group.slug)}
			<h3 id="countries-{group.slug}">{group.name}</h3>
			<ul aria-labelledby="countries-{group.slug}">
				{#each group.countries as country (country.slug)}
					<li>
						<a
							href={resolve('/country/[slug]', { slug: country.slug })}
							aria-current={country.slug === selected ? 'page' : undefined}
						>
							{country.name}
						</a>
					</li>
				{/each}
			</ul>
		{/each}
	</div>
</nav>

<style>
	.country-list {
		position: absolute;
		top: 45px;
		left: 140px;
		width: 17rem;
		max-height: calc(100dvh - 90px);
		display: flex;
		flex-direction: column;
		background: rgba(0, 0, 0, 0.85);
		border-radius: 5px;
		z-index: 3;
	}

	.header {
		display: flex;
		align-items: center;
		justify-content: space-between;
		padding: 0.5rem 0.5rem 0.5rem 1rem;
	}

	h2 {
		margin: 0;
		font-size: 1.2rem;
		font-weight: 400;
		color: gold;
	}

	.close {
		display: grid;
		place-items: center;
		width: 44px;
		height: 44px;
		font-size: 1.2rem;
		color: white;
		background: none;
		border: none;
		border-radius: 5px;
		cursor: pointer;
	}

	.groups {
		overflow-y: auto;
		padding-bottom: 0.5rem;
	}

	h3 {
		position: sticky;
		top: 0;
		margin: 0;
		padding: 0.5rem 1rem;
		font-size: 0.95rem;
		font-weight: 600;
		color: gold;
		background: black;
	}

	ul {
		list-style: none;
		margin: 0;
		padding: 0;
	}

	a {
		display: block;
		padding: 0.55rem 1rem;
		color: white;
		text-decoration: none;
	}

	a:hover {
		color: greenyellow;
		text-decoration: underline;
	}

	a[aria-current='page'] {
		color: greenyellow;
		font-weight: 600;
		border-left: 4px solid rgb(230, 0, 0);
		padding-left: calc(1rem - 4px);
	}

	@media (max-width: 760px) {
		.country-list {
			top: 76px;
			left: 0.5rem;
			right: 0.5rem;
			width: auto;
			background: black;
		}
	}
</style>
