<script module>
	/** @typedef {{ kind: 'home' } | { kind: 'continent' | 'country', slug: string }} View */
</script>

<script>
	import { onMount, untrack } from 'svelte';
	import { preloadData } from '$app/navigation';
	import { asset, resolve } from '$app/paths';
	import 'mapbox-gl/dist/mapbox-gl.css';
	import { CONTINENTS } from '#lib/continents.js';
	import { COUNTRY_ZOOM, HOME_VIEW, MAPBOX_STYLE, NARROW_QUERY } from '#lib/constants.js';

	/**
	 * `view` follows the route: the world on the front page, a continent, or a country.
	 * @type {{
	 *   countries: { name: string, slug: string, center: [number, number] }[],
	 *   view: View,
	 *   onCountryClick: (slug: string) => void
	 * }}
	 */
	let { countries, view, onCountryClick } = $props();

	const SOURCE = 'countries';
	const FILL_LAYER = 'countries-fill';
	const NO_PADDING = { top: 0, bottom: 0, left: 0, right: 0 };
	/** Narrowest strip beside the info panel that a continent is fitted into. */
	const MIN_FREE_WIDTH = 320;

	/** @type {HTMLDivElement} */
	let container;
	/** @type {import('mapbox-gl').Map | null} */
	let map = null;
	let layersReady = $state(false);
	let unavailable = $state(false);
	/** True while the camera animates; exposed as data-moving for tests. */
	let moving = $state(false);

	/** @type {string | null} */
	let hoveredName = null;
	/** @type {string | null} */
	let selectedName = null;
	let shownOnce = false;
	/** The view the camera was last moved to, so a route change after a map click does not move it twice. */
	let shownKey = '';
	/** Where the user clicked, so the map centres there like before. @type {{ slug: string, lngLat: [number, number] } | null} */
	let pendingClick = null;

	const bySlug = $derived(new Map(countries.map((c) => [c.slug, c])));
	const byName = $derived(new Map(countries.map((c) => [c.name, c])));
	const continentBySlug = new Map(CONTINENTS.map((c) => [c.slug, c]));

	const isNarrow = () => window.matchMedia(NARROW_QUERY).matches;

	// The info panel covers part of the map (the lower half on narrow screens,
	// the right-hand side on wide ones), so centre in the part that is still visible.
	const panelPadding = () =>
		isNarrow()
			? { ...NO_PADDING, bottom: Math.round(window.innerHeight * 0.5) }
			: { ...NO_PADDING, right: Math.min(650, window.innerWidth - 50) + 25 };

	/**
	 * The part of the screen not covered by the toolbar or the info panel, as
	 * padding from each edge. A continent is fitted into this area: to the left
	 * of the panel on wide screens, above it on narrow ones.
	 */
	const freeArea = () => {
		const margin = 16;
		const width = window.innerWidth;
		const height = window.innerHeight;
		const panel = document.getElementById('info')?.getBoundingClientRect();
		const toolbar = document.querySelector('.home-info-icons')?.getBoundingClientRect();
		// Leave room for the Mapbox logo and attribution along the bottom edge.
		const padding = { top: margin, left: margin, right: margin, bottom: margin + 24 };
		if (isNarrow()) {
			if (toolbar) padding.top = toolbar.bottom + margin;
			if (panel) padding.bottom = height - panel.top + margin;
		} else {
			if (toolbar) padding.left = toolbar.right + margin;
			// Left of the panel, unless that strip is too narrow to be useful
			// (around 1024 px wide screens); then use the space above the panel.
			if (panel && panel.left - padding.left - margin >= MIN_FREE_WIDTH) padding.right = width - panel.left + margin;
			else if (panel) padding.bottom = height - panel.top + margin;
		}
		// Never let the padding swallow the whole map.
		padding.top = Math.min(padding.top, height * 0.4);
		padding.bottom = Math.min(padding.bottom, height * 0.7);
		padding.right = Math.min(padding.right, width * 0.75);
		return padding;
	};

	/**
	 * @param {View} target
	 * @returns {import('mapbox-gl').CameraOptions}
	 */
	const cameraFor = (target) => {
		if (target.kind === 'continent') {
			const continent = continentBySlug.get(target.slug);
			const padding = freeArea();
			const camera = continent && map?.cameraForBounds(continent.bounds, { padding, pitch: 0, bearing: 0 });
			return camera ? { ...camera, pitch: 0, bearing: 0, padding } : {};
		}
		if (target.kind === 'country') {
			const center = pendingClick?.slug === target.slug ? pendingClick.lngLat : bySlug.get(target.slug)?.center;
			return { center, zoom: COUNTRY_ZOOM, padding: panelPadding() };
		}
		return { ...HOME_VIEW, padding: NO_PADDING };
	};

	/**
	 * Jump straight there if asked to or if the user prefers reduced motion.
	 * @param {import('mapbox-gl').CameraOptions} camera
	 * @param {'fly' | 'ease' | 'jump'} kind
	 */
	const move = (camera, kind) => {
		if (!map) return;
		if (kind === 'jump' || window.matchMedia('(prefers-reduced-motion: reduce)').matches) map.jumpTo(camera);
		else if (kind === 'ease') map.easeTo(camera);
		else map.flyTo(camera);
	};

	/** @param {string | null} name @param {Record<string, boolean>} state */
	const setState = (name, state) => {
		if (map && name) map.setFeatureState({ source: SOURCE, id: name }, state);
	};

	/** @param {View} target */
	const keyOf = (target) => (target.kind === 'home' ? 'home' : `${target.kind}:${target.slug}`);

	/** @param {View} target @param {{ initial?: boolean, force?: boolean }} [options] */
	const show = (target, { initial = false, force = false } = {}) => {
		const name = target.kind === 'country' ? (bySlug.get(target.slug)?.name ?? null) : null;
		if (name !== selectedName) {
			setState(selectedName, { selected: false });
			selectedName = name;
			setState(selectedName, { selected: true });
		}

		const key = keyOf(target);
		if (key === shownKey && !force) return;
		shownKey = key;

		// On first render the front page already starts in the right place; a
		// country page needs the padding for the info panel and a continent page
		// is fitted next to it.
		if (initial && target.kind === 'home') return;
		// Countries ease (short and direct); a flyTo zooms out and back in, which
		// made the first country choice feel slow. Continents and home still fly.
		const kind = initial ? 'jump' : target.kind === 'country' ? 'ease' : 'fly';
		move(cameraFor(target), kind);
		pendingClick = null;
	};

	$effect(() => {
		const target = view;
		if (!layersReady) return;
		untrack(() => {
			show(target, { initial: !shownOnce });
			shownOnce = true;
		});
	});

	onMount(() => {
		if (!__MAPBOX_TOKEN__) {
			unavailable = true;
			return;
		}

		let cancelled = false;
		/** @type {import('mapbox-gl').Map | undefined} */
		let instance;

		(async () => {
			const { default: mapboxgl } = await import('mapbox-gl');
			if (cancelled) return;

			mapboxgl.accessToken = __MAPBOX_TOKEN__;
			// Start where the page is (HOME_VIEW on the front page, the same place
			// the Home link flies to), not at the Mapbox style's own centre.
			const continent = view.kind === 'continent' ? continentBySlug.get(view.slug) : undefined;
			const start = cameraFor(view);
			try {
				instance = new mapboxgl.Map({
					container,
					style: MAPBOX_STYLE,
					// A continent page starts fitted next to the info panel.
					...(continent
						? { bounds: continent.bounds, fitBoundsOptions: { padding: freeArea(), pitch: 0 } }
						: { center: start.center, zoom: start.zoom }),
					pitch: continent ? 0 : (start.pitch ?? 40),
					locale: {
						'Map.Title':
							'Interactive map. Use the arrow keys to pan and plus or minus to zoom. To choose a country with the keyboard, use the country list.'
					}
				});
			} catch (error) {
				console.error('Could not start the map:', error);
				unavailable = true;
				return;
			}
			const m = instance;
			map = m;

			m.addControl(new mapboxgl.NavigationControl({ visualizePitch: true }), 'top-right');
			m.on('movestart', () => (moving = true));
			m.on('moveend', () => (moving = false));
			m.on('error', (event) => console.error('Mapbox error:', event.error));

			m.on('load', async () => {
				let geojson;
				try {
					const response = await fetch(asset('data/countries.geojson'));
					if (!response.ok) throw new Error(`status ${response.status}`);
					geojson = await response.json();
				} catch (error) {
					console.error('Could not load the countries:', error);
					if (!cancelled) unavailable = true;
					return;
				}
				if (cancelled) return;

				m.addSource(SOURCE, { type: 'geojson', data: geojson, promoteId: 'name' });
				m.addLayer({
					id: FILL_LAYER,
					type: 'fill',
					source: SOURCE,
					paint: {
						'fill-color': [
							'case',
							['boolean', ['feature-state', 'selected'], false],
							'rgba(230, 0, 0, 0.3)',
							['boolean', ['feature-state', 'hover'], false],
							'rgba(0, 0, 0, 0.3)',
							'rgba(0, 0, 0, 0)'
						]
					}
				});

				/** @param {{ features?: unknown[] }} event */
				const featureName = (event) =>
					/** @type {string | undefined} */ (/** @type {any} */ (event.features?.[0])?.properties?.name);

				m.on('mousemove', FILL_LAYER, (event) => {
					const name = featureName(event);
					if (!name || name === hoveredName) return;
					setState(hoveredName, { hover: false });
					hoveredName = name;
					setState(hoveredName, { hover: true });
					m.getCanvas().style.cursor = 'pointer';
					// Fetch the country page's code and data while the pointer is over
					// it, so a click navigates without waiting for the network.
					const country = byName.get(name);
					if (country) preloadData(resolve('/country/[slug]', { slug: country.slug })).catch(() => {});
				});

				m.on('mouseleave', FILL_LAYER, () => {
					setState(hoveredName, { hover: false });
					hoveredName = null;
					m.getCanvas().style.cursor = '';
				});

				m.on('click', FILL_LAYER, (event) => {
					const name = featureName(event);
					const country = name ? byName.get(name) : undefined;
					if (!country) return;
					pendingClick = { slug: country.slug, lngLat: [event.lngLat.lng, event.lngLat.lat] };
					// Highlight and move at once, without waiting for the page to load.
					// Clicking the selected country again re-centres on the click, as before.
					show({ kind: 'country', slug: country.slug }, { force: true });
					if (!(view.kind === 'country' && view.slug === country.slug)) onCountryClick(country.slug);
				});

				layersReady = true;
			});
		})();

		return () => {
			cancelled = true;
			instance?.remove();
			map = null;
		};
	});
</script>

<div class="map" bind:this={container} data-testid="map" data-ready={layersReady} data-moving={moving}></div>

{#if unavailable}
	<p class="map-unavailable" role="status">
		The map could not be loaded. Use the country list to choose a country.
	</p>
{/if}

<style>
	.map {
		position: fixed;
		inset: 0;
		z-index: 0;
		background: #070b16;
	}

	.map-unavailable {
		position: absolute;
		z-index: 1;
		top: 1rem;
		right: 1rem;
		max-width: 20rem;
		padding: 0.75rem 1rem;
		background: rgba(0, 0, 0, 0.8);
		border-radius: 5px;
	}

	/* Mapbox's own controls need a visible keyboard focus indicator on the dark map. */
	.map :global(.mapboxgl-ctrl button:focus-visible),
	.map :global(.mapboxgl-canvas:focus-visible) {
		outline: 3px solid gold;
		outline-offset: -3px;
	}
</style>
