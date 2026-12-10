<script>
	import { resolve } from '$app/paths';
	import Icon from './Icon.svelte';

	/**
	 * @type {{
	 *   countries: { name: string, slug: string }[],
	 *   selected: string | null,
	 *   onClose: () => void,
	 *   onChoose: () => void
	 * }}
	 */
	let { countries, selected, onClose, onChoose } = $props();
</script>

<nav class="country-list" id="country-list" aria-labelledby="country-list-title">
	<div class="header">
		<h2 id="country-list-title" tabindex="-1">Countries</h2>
		<button type="button" class="close" onclick={onClose} aria-label="Close country list">
			<Icon name="close" />
		</button>
	</div>
	<ul>
		{#each countries as country (country.slug)}
			<li>
				<a
					href={resolve('/country/[slug]', { slug: country.slug })}
					aria-current={country.slug === selected ? 'page' : undefined}
					onclick={onChoose}
				>
					{country.name}
				</a>
			</li>
		{/each}
	</ul>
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

	ul {
		list-style: none;
		margin: 0;
		padding: 0 0 0.5rem;
		overflow-y: auto;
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
			max-height: calc(100dvh - 90px);
			background: black;
		}
	}
</style>
