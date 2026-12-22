<script>
	import '#lib/app.css';
	import { tick } from 'svelte';
	import { afterNavigate, goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/state';
	import CountryList from '#lib/components/CountryList.svelte';
	import Icon from '#lib/components/Icon.svelte';
	import Intro from '#lib/components/Intro.svelte';
	import WorldMap from '#lib/components/WorldMap.svelte';

	let { data, children } = $props();

	// The welcome panel is open on the front page, like before; other pages open straight on the data.
	let introOpen = $state(page.route.id === '/');
	let listOpen = $state(false);

	/** @type {{ kind: 'home' } | { kind: 'continent' | 'country', slug: string }} */
	const view = $derived(
		page.params.slug
			? { kind: 'country', slug: page.params.slug }
			: page.params.continent
				? { kind: 'continent', slug: page.params.continent }
				: { kind: 'home' }
	);
	const selected = $derived(page.params.slug ?? null);

	/** @param {string} id */
	const focusById = async (id) => {
		await tick();
		document.getElementById(id)?.focus();
	};

	// Opening a continent or country closes the welcome panel and the country
	// list, and moves focus to the new heading, so keyboard and screen reader
	// users land on the data.
	afterNavigate(({ to, type }) => {
		if (type === 'enter' || !to) return;
		const home = to.route.id === '/';
		introOpen = home;
		listOpen = false;
		if (!home) focusById('info-title');
	});

	const goHome = () => {
		introOpen = true;
		listOpen = false;
	};

	const toggleList = () => {
		listOpen = !listOpen;
		if (listOpen) focusById('country-list-title');
	};

	const closeList = () => {
		listOpen = false;
		focusById('countries-button');
	};

	/** @param {KeyboardEvent} event */
	const onKeydown = (event) => {
		if (event.key === 'Escape' && listOpen) closeList();
	};
</script>

<svelte:head>
	{#if page.data.title}
		<title>{page.data.title} – Foreign Aid Kit</title>
		<meta name="description" content={page.data.description} />
		<link rel="canonical" href={page.url.origin + page.url.pathname} />
	{/if}
</svelte:head>

<svelte:window onkeydown={onKeydown} />

<a class="skip-link" href="#main">Skip to main content</a>

<header class="toolbar">
	<nav class="home-info-icons" aria-label="Main">
		<a class="icon" href={resolve('/')} onclick={goHome} aria-label="Home" title="Go home">
			<Icon name="home" />
		</a>
		<button
			type="button"
			class="icon info-icon"
			class:attention={introOpen}
			aria-label="About Foreign Aid Kit"
			title="Get info"
			aria-expanded={introOpen}
			aria-controls="intro"
			onclick={() => (introOpen = !introOpen)}
		>
			<Icon name="info" />
		</button>
		<button
			type="button"
			class="icon"
			id="countries-button"
			aria-label="Countries"
			title="Choose a country"
			aria-expanded={listOpen}
			aria-controls="country-list"
			onclick={toggleList}
		>
			<Icon name="list" />
		</button>
	</nav>

	<!-- Always in the HTML, so search engines find the links to all the countries. -->
	<CountryList countries={data.countries} {selected} hidden={!listOpen} onClose={closeList} />
</header>

<main id="main" tabindex="-1">
	{#if introOpen}
		<Intro />
	{/if}
	<div class="page-content" hidden={introOpen}>
		{@render children()}
	</div>
</main>

<WorldMap countries={data.countries} {view} onCountryClick={(slug) => goto(resolve('/country/[slug]', { slug }))} />

<style>
	.skip-link {
		position: absolute;
		top: 0.5rem;
		left: 0.5rem;
		z-index: 10;
		padding: 0.75rem 1rem;
		background: black;
		color: gold;
		border-radius: 5px;
		transform: translateY(-200%);
	}

	.skip-link:focus {
		transform: none;
	}

	.home-info-icons {
		position: absolute;
		top: 45px;
		left: 65px;
		z-index: 3;
		display: flex;
		flex-direction: column;
		align-items: center;
		background: rgba(0, 0, 0, 0.8);
		border-radius: 5px;
	}

	.icon {
		display: grid;
		place-items: center;
		width: 3.4rem;
		height: 3.4rem;
		font-size: 2.5rem;
		color: white;
		background: none;
		border: none;
		border-radius: 5px;
		cursor: pointer;
		padding: 0;
	}

	.icon :global(svg) {
		transition: transform 0.15s;
	}

	.icon:hover :global(svg) {
		transform: scale(1.1);
	}

	.info-icon.attention {
		color: gold;
	}

	.info-icon.attention :global(svg) {
		animation: pulsate 1.5s 3;
	}

	main:focus {
		outline: none;
	}

	@keyframes pulsate {
		50% {
			transform: scale(1.1);
		}
		75% {
			transform: rotate(360deg);
		}
		100% {
			transform: scale(1);
		}
	}

	@media (prefers-reduced-motion: reduce) {
		.info-icon.attention :global(svg) {
			animation: none;
		}

		.icon :global(svg) {
			transition: none;
		}
	}

	@media (max-width: 760px) {
		.home-info-icons {
			top: 12px;
			left: 12px;
			flex-direction: row;
		}

		.icon {
			width: 3rem;
			height: 3rem;
			font-size: 1.8rem;
		}
	}
</style>
