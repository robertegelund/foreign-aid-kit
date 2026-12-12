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
	import { fitPoints, outline } from '#lib/fit.js';

	/**
	 * `view` follows the route: the world on the front page, a continent, or a country.
	 * @type {{
	 *   countries: { name: string, slug: string, continent: string, center: [number, number] }[],
	 *   view: View,
	 *   onCountryClick: (slug: string) => void
	 * }}
	 */
	let { countries, view, onCountryClick } = $props();

	const SOURCE = 'countries';
	const FILL_LAYER = 'countries-fill';
	// The country names, a layer of the Mapbox style (Mapbox Streets data).
	const LABEL_LAYER = 'country-label';
	const NO_PADDING = { top: 0, bottom: 0, left: 0, right: 0 };
	/** Countries outside the active continent are painted almost black, so they fade into the dark sea. */
	const DIMMED = 'rgba(0, 0, 0, 0.9)';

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

	/** Border points per continent slug and per country name, filled when the borders load. */
	/** @type {Map<string, number[]>} */
	const continentOutlines = new Map();
	/** @type {Map<string, number[]>} */
	const countryOutlines = new Map();

	const bySlug = $derived(new Map(countries.map((c) => [c.slug, c])));
	const byName = $derived(new Map(countries.map((c) => [c.name, c])));
	const continentBySlug = new Map(CONTINENTS.map((c) => [c.slug, c]));

	const isNarrow = () => window.matchMedia(NARROW_QUERY).matches;

	/** @param {string} selector */
	const box = (selector) => {
		const rect = document.querySelector(selector)?.getBoundingClientRect();
		return rect && rect.width > 0 && rect.height > 0 ? rect : undefined;
	};

	/**
	 * What covers the map: the toolbar and the zoom buttons along the top, the
	 * info panel (to the right on wide screens, a bottom sheet on narrow ones)
	 * and the Mapbox logo and attribution along the bottom.
	 * With `centred`, the shape must stay clear of the panel's whole height
	 * and is centred in the area left of it (above it on narrow screens).
	 * With `underPanel`, the shape may go under the panel (see cameraFor).
	 * @param {{ margin: number, marginX?: number, maxZoom?: number, centred?: boolean, underPanel?: boolean }} options
	 * @returns {import('#lib/fit.js').Screen}
	 */
	const screenFor = ({ margin, marginX = margin, maxZoom, centred = false, underPanel = false }) => {
		const width = container.clientWidth;
		const height = container.clientHeight;
		const panel = underPanel ? undefined : box('#info');
		/** @type {import('#lib/fit.js').Box[]} */
		const top = [box('.home-info-icons'), box('.mapboxgl-ctrl-top-right')].filter((b) => b !== undefined);
		/** @type {import('#lib/fit.js').Box[]} */
		const bottom = [box('.mapboxgl-ctrl-bottom-left'), box('.mapboxgl-ctrl-bottom-right')].filter((b) => b !== undefined);
		const narrow = isNarrow();
		if (panel) {
			// The panel reaches to the right edge and down to the bottom, whatever its own size.
			const panelTop = centred && !narrow ? 0 : panel.top;
			bottom.push({ left: narrow ? 0 : panel.left, right: width, top: panelTop, bottom: height });
		}
		const freeRight = panel && !narrow ? panel.left : width;
		const freeBottom = panel && narrow ? panel.top : height;
		return {
			width,
			height,
			margin,
			marginX,
			top,
			bottom,
			// On wide screens the shape is kept to the left of the panel, not above it.
			leftOf: panel && !narrow ? panel.left - marginX : undefined,
			maxZoom,
			target: centred ? { x: freeRight / 2, y: freeBottom / 2 } : undefined
		};
	};

	/**
	 * Fallback before the borders have loaded: the info panel covers part of
	 * the map (the lower half on narrow screens, the right-hand side on wide
	 * ones), so centre in the part that is still visible.
	 */
	const panelPadding = () => {
		const panel = document.getElementById('info')?.getBoundingClientRect();
		if (isNarrow()) return { ...NO_PADDING, bottom: Math.round(window.innerHeight * 0.5) };
		return { ...NO_PADDING, right: panel ? Math.round(window.innerWidth - panel.left) : Math.min(650, window.innerWidth - 50) + 25 };
	};

	/**
	 * @param {View} target
	 * @returns {import('mapbox-gl').CameraOptions}
	 */
	const cameraFor = (target) => {
		if (target.kind === 'continent') {
			// The whole continent, centred in the area left of the panel (above the
			// sheet on phones) and clear of the panel's whole height, so no country
			// slides in above the panel or under it when the panel grows (the data
			// table). The wider margin sideways leaves room for the labels of the
			// outermost countries (Senegal, Somalia), which reach past their
			// borders. Only land counts: the sea around the continent may be cut.
			// On phones America cannot fit above the info sheet: Mapbox does not
			// pan past the South Pole, so Cape Horn would have to sit lower than the
			// sheet's top edge. Then the continent may reach under the sheet.
			const points = continentOutlines.get(target.slug) ?? [];
			const [margin, marginX] = isNarrow() ? [24, 32] : [32, 64];
			const fit =
				fitPoints(points, screenFor({ margin, marginX, centred: true })) ??
				fitPoints(points, screenFor({ margin, centred: true })) ??
				fitPoints(points, screenFor({ margin: 16, centred: true })) ??
				fitPoints(points, screenFor({ margin: 16, underPanel: true }));
			if (fit) return { ...fit, pitch: 0, bearing: 0, padding: NO_PADDING };
			const continent = continentBySlug.get(target.slug);
			return continent && map ? (map.cameraForBounds(continent.bounds, { padding: panelPadding(), pitch: 0 }) ?? {}) : {};
		}
		if (target.kind === 'country') {
			// The whole country with some land and sea around it, so its outline
			// and the map's own label for it are always in view. Small countries
			// stop at zoom 6, so the neighbours still show where it is.
			const country = bySlug.get(target.slug);
			const margin = isNarrow() ? 32 : 64;
			const points = country ? (countryOutlines.get(country.name) ?? []) : [];
			// Very large countries (Russia) may not fit with that margin, or at all
			// next to the panel; then try a smaller margin, then under the panel.
			const fit =
				fitPoints(points, screenFor({ margin, maxZoom: 6, centred: true })) ??
				fitPoints(points, screenFor({ margin: 16, maxZoom: 6 })) ??
				fitPoints(points, screenFor({ margin: 16, maxZoom: 6, underPanel: true }));
			if (fit) return { ...fit, pitch: 0, bearing: 0, padding: NO_PADDING };
			return { center: country?.center, zoom: COUNTRY_ZOOM, padding: panelPadding() };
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

	/**
	 * The continent to keep in full colour: the chosen continent, or the
	 * continent of the chosen country. None on the front page.
	 * @param {View} target
	 */
	const activeContinent = (target) =>
		target.kind === 'continent' ? target.slug : target.kind === 'country' ? (bySlug.get(target.slug)?.continent ?? null) : null;

	/**
	 * Selected country red, hovered country darker, and every country outside
	 * the active continent dimmed so the active one stands out.
	 * @param {string | null} active
	 * @returns {import('mapbox-gl').ExpressionSpecification}
	 */
	const fillColor = (active) => [
		'case',
		['boolean', ['feature-state', 'selected'], false],
		'rgba(230, 0, 0, 0.3)',
		['boolean', ['feature-state', 'hover'], false],
		'rgba(0, 0, 0, 0.3)',
		active ? ['!=', ['get', 'continent'], active] : false,
		DIMMED,
		'rgba(0, 0, 0, 0)'
	];

	/**
	 * ISO 3166-1 alpha-2 codes of the countries on each continent, from the
	 * borders file; Mapbox Streets labels carry the same code (iso_3166_1).
	 * @type {Map<string, string[]>}
	 */
	const labelCodes = new Map();
	/** The style's own text size, before the active continent is made larger. @type {any} */
	let labelSize;

	/**
	 * Country names: white with a dark outline, so they read over desert, forest
	 * and sea alike, and only the names on the active continent stand out. The
	 * rest are faint, like the dimmed countries under them.
	 * @param {string | null} active
	 */
	const styleLabels = (active) => {
		if (!map?.getLayer(LABEL_LAYER)) return;
		/** @type {any} */
		const on = active ? ['in', ['get', 'iso_3166_1'], ['literal', labelCodes.get(active) ?? []]] : true;
		// Larger only on a chosen continent, not on the world view.
		const big = active ? on : false;
		map.setPaintProperty(LABEL_LAYER, 'text-color', ['case', on, '#ffffff', 'rgba(255, 255, 255, 0.4)']);
		map.setPaintProperty(LABEL_LAYER, 'text-halo-color', ['case', on, 'rgba(0, 0, 0, 0.85)', 'rgba(0, 0, 0, 0)']);
		map.setPaintProperty(LABEL_LAYER, 'text-halo-width', 1.5);
		map.setPaintProperty(LABEL_LAYER, 'text-halo-blur', 0.5);
		// 15 % larger on the active continent: scale every output of the style's
		// zoom curve, which must stay the outermost expression.
		if (Array.isArray(labelSize) && (labelSize[0] === 'interpolate' || labelSize[0] === 'step')) {
			const first = labelSize[0] === 'interpolate' ? 3 : 2;
			/** @type {any} */
			const scaled = labelSize.map((/** @type {any} */ part, /** @type {number} */ i) =>
				i >= first && (i - first) % 2 === (labelSize[0] === 'interpolate' ? 1 : 0)
					? ['*', part, ['case', big, 1.15, 1]]
					: part
			);
			map.setLayoutProperty(LABEL_LAYER, 'text-size', scaled);
		}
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

		map?.setPaintProperty(FILL_LAYER, 'fill-color', fillColor(activeContinent(target)));
		styleLabels(activeContinent(target));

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
					// A continent page starts roughly fitted next to the info panel; it is
					// fitted to the borders as soon as they have loaded.
					...(continent
						? { bounds: continent.bounds, fitBoundsOptions: { padding: panelPadding(), pitch: 0 } }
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

				for (const c of CONTINENTS) {
					const features = geojson.features.filter((/** @type {any} */ f) => f.properties.continent === c.slug);
					continentOutlines.set(c.slug, outline(features, { bounds: c.bounds }));
				}
				for (const feature of geojson.features) {
					const country = byName.get(feature.properties.name);
					const bounds = country && continentBySlug.get(country.continent)?.bounds;
					if (!country || !bounds) continue;
					// The parts of the country on or near its continent, 5° around it.
					/** @type {[[number, number], [number, number]]} */
					const near = [
						[bounds[0][0] - 5, bounds[0][1] - 5],
						[bounds[1][0] + 5, bounds[1][1] + 5]
					];
					countryOutlines.set(country.name, outline([feature], { near, cell: 0.05 }));
				}

				m.addSource(SOURCE, { type: 'geojson', data: geojson, promoteId: 'name' });
				m.addLayer({
					id: FILL_LAYER,
					type: 'fill',
					source: SOURCE,
					paint: {
						'fill-color': fillColor(activeContinent(view))
					}
				});

				// The names go above the dimming, which would otherwise cover them.
				for (const feature of geojson.features) {
					const { continent, iso2 } = feature.properties;
					if (iso2) labelCodes.set(continent, [...(labelCodes.get(continent) ?? []), iso2]);
				}
				if (m.getLayer(LABEL_LAYER)) {
					m.moveLayer(LABEL_LAYER);
					labelSize = m.getLayoutProperty(LABEL_LAYER, 'text-size');
					styleLabels(activeContinent(view));
				}

				/** @param {{ features?: unknown[] }} event */
				const featureName = (event) =>
					/** @type {string | undefined} */ (/** @type {any} */ (event.features?.[0])?.properties?.name);

				const clearHover = () => {
					setState(hoveredName, { hover: false });
					hoveredName = null;
					m.getCanvas().style.cursor = '';
				};

				m.on('mousemove', FILL_LAYER, (event) => {
					const name = featureName(event);
					// The rest of the world is drawn only to be dimmed; it cannot be chosen.
					if (!name || !byName.has(name)) return clearHover();
					if (name === hoveredName) return;
					setState(hoveredName, { hover: false });
					hoveredName = name;
					setState(hoveredName, { hover: true });
					m.getCanvas().style.cursor = 'pointer';
					// Fetch the country page's code and data while the pointer is over
					// it, so a click navigates without waiting for the network.
					const country = byName.get(name);
					if (country) preloadData(resolve('/country/[slug]', { slug: country.slug })).catch(() => {});
				});

				m.on('mouseleave', FILL_LAYER, clearHover);

				m.on('click', FILL_LAYER, (event) => {
					const name = featureName(event);
					const country = name ? byName.get(name) : undefined;
					if (!country) return;
					// Highlight and move at once, without waiting for the page to load.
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
