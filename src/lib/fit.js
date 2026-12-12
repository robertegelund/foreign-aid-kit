// Fitting a continent or a country into the part of the screen that the info
// panel, the toolbar and the map controls leave free.
//
// A plain bounding box (Mapbox fitBounds) treats the shape as a rectangle, so
// its empty corners (the ocean south-east of Africa, the sea north of Turkey)
// must stay clear of the panel and the toolbar too. Here every border point is
// checked instead, so the shape itself may slide past the panel and the
// toolbar and the map can zoom in further without cutting any border.
//
// Coordinates are Web Mercator "world" units, as in Mapbox: x and y run from
// 0 to 1 across the world at zoom 0, and the world is 512 × 2^zoom pixels.

/** @param {number} lng */
export const mercatorX = (lng) => (lng + 180) / 360;
/** @param {number} lat */
export const mercatorY = (lat) => (1 - Math.log(Math.tan(Math.PI / 4 + (lat * Math.PI) / 360)) / Math.PI) / 2;
/** @param {number} x */
const lngOf = (x) => x * 360 - 180;
/** @param {number} y */
const latOf = (y) => (360 / Math.PI) * Math.atan(Math.exp(Math.PI * (1 - 2 * y))) - 90;

/**
 * Border points of the features, in world units, at most one per grid cell
 * of `cell` degrees (the borders have far more points than the fit needs).
 * Points outside `bounds` ([[west, south], [east, north]]) are left out.
 * With `near`, whole islands and other parts that lie entirely outside those
 * bounds are left out instead (France's overseas territories, Russia's tip
 * across the date line), unless that would leave nothing.
 * @param {any[]} features GeoJSON Polygon or MultiPolygon features
 * @param {{ bounds?: [[number, number], [number, number]], near?: [[number, number], [number, number]], cell?: number }} [options]
 * @returns {number[]} x0, y0, x1, y1, ...
 */
export const outline = (features, { bounds, near, cell = 0.25 } = {}) => {
	const [[west, south], [east, north]] = bounds ?? [
		[-180, -90],
		[180, 90]
	];
	/** @param {number[][][]} polygon */
	const isNear = (polygon) =>
		!near ||
		polygon[0].some(([lng, lat]) => lng >= near[0][0] && lng <= near[1][0] && lat >= near[0][1] && lat <= near[1][1]);
	/** @type {number[][][][]} */
	const all = features.flatMap((f) =>
		f.geometry.type === 'Polygon' ? [f.geometry.coordinates] : f.geometry.coordinates
	);
	const kept = all.filter(isNear);
	const seen = new Set();
	/** @type {number[]} */
	const points = [];
	for (const polygon of kept.length > 0 ? kept : all) {
		for (const ring of polygon) {
			for (const [lng, lat] of ring) {
				if (lng < west || lng > east || lat < south || lat > north) continue;
				const key = `${Math.round(lng / cell)},${Math.round(lat / cell)}`;
				if (seen.has(key)) continue;
				seen.add(key);
				points.push(mercatorX(lng), mercatorY(lat));
			}
		}
	}
	return points;
};

/**
 * @typedef {{ left: number, right: number, top: number, bottom: number }} Box
 * @typedef {{
 *   width: number,
 *   height: number,
 *   margin: number,
 *   marginX?: number,
 *   top: Box[],
 *   bottom: Box[],
 *   leftOf?: number,
 *   maxZoom?: number,
 *   target?: { x: number, y: number }
 * }} Screen
 *   `top`: boxes along the top edge (toolbar, zoom buttons): points under them
 *   must lie below them. `bottom`: boxes along the bottom or the right (the
 *   panel, the Mapbox logo): points under them must lie above them. Every
 *   point keeps `margin` pixels from the screen edges and from the boxes.
 *   `marginX`: a larger margin sideways (left and right edges, the sides of
 *   the boxes), for the map's labels, which may reach past the border.
 *   `leftOf`: the middle of the shape must lie left of this x (the panel).
 *   `target`: where to put the middle of the shape, as near as it fits;
 *   without it the shape is centred in the room that is left.
 */

/**
 * The largest zoom, and its centre, at which every point is on screen and
 * clear of the boxes. Null when there is no room at all.
 * @param {number[]} points from outline()
 * @param {Screen} screen
 * @returns {{ center: [number, number], zoom: number } | null}
 */
export const fitPoints = (points, screen) => {
	if (points.length < 2) return null;
	const { width, height, margin, top, bottom, leftOf, maxZoom = 22, target } = screen;
	const marginX = screen.marginX ?? margin;
	let minX = Infinity;
	let maxX = -Infinity;
	let minY = Infinity;
	let maxY = -Infinity;
	for (let i = 0; i < points.length; i += 2) {
		minX = Math.min(minX, points[i]);
		maxX = Math.max(maxX, points[i]);
		minY = Math.min(minY, points[i + 1]);
		maxY = Math.max(maxY, points[i + 1]);
	}
	const tops = top.map((b) => ({
		x0: b.left - marginX,
		x1: b.right + marginX,
		y: b.bottom + margin
	}));
	const bottoms = bottom.map((b) => ({
		x0: b.left - marginX,
		x1: b.right + marginX,
		y: b.top - margin
	}));
	const steps = 64;

	/**
	 * Every horizontal offset (tx) at which the shape fits at this scale, with
	 * the range of vertical offsets (ty) that fit with it.
	 * @param {number} scale pixels per world unit
	 */
	const placements = (scale) => {
		const txMin = marginX - scale * minX;
		const txMax = width - marginX - scale * maxX;
		/** @type {{ tx: number, lo: number, hi: number }[]} */
		const found = [];
		if (txMin > txMax) return found;
		const candidates = Array.from({ length: steps + 1 }, (_, step) => txMin + ((txMax - txMin) * step) / steps);
		// Also try the offset that puts the middle exactly on the target.
		if (target) candidates.push(Math.min(Math.max(target.x - (scale * (minX + maxX)) / 2, txMin), txMax));
		for (const tx of candidates) {
			if (leftOf !== undefined && tx + (scale * (minX + maxX)) / 2 > leftOf) continue;
			// Mapbox never shows past the top or bottom of the world, so the
			// world (ty to ty + scale) must cover the whole screen height.
			let lo = Math.max(margin - scale * minY, height - scale);
			let hi = Math.min(height - margin - scale * maxY, 0);
			for (let i = 0; i < points.length && lo <= hi; i += 2) {
				const x = scale * points[i] + tx;
				const y = scale * points[i + 1];
				for (const b of tops) if (x >= b.x0 && x <= b.x1 && b.y - y > lo) lo = b.y - y;
				for (const b of bottoms) if (x >= b.x0 && x <= b.x1 && b.y - y < hi) hi = b.y - y;
			}
			if (lo <= hi) found.push({ tx, lo, hi });
		}
		return found;
	};

	// The fit is not monotonic at low zoom (there the world may be too small
	// to cover the screen), so step up in quarter levels to the last zoom that
	// fits, then refine it by halving.
	/** @param {number} zoom */
	const fits = (zoom) => placements(512 * 2 ** zoom).length > 0;
	const ceiling = Math.min(maxZoom, 12);
	let low = -1;
	for (let zoom = 0; zoom <= ceiling; zoom += 0.25) if (fits(zoom)) low = zoom;
	if (low < 0) return null;
	let high = Math.min(low + 0.25, ceiling);
	for (let i = 0; i < 12 && high - low > 1e-4; i++) {
		const mid = (low + high) / 2;
		if (fits(mid)) low = mid;
		else high = mid;
	}

	const scale = 512 * 2 ** low;
	const found = placements(scale);
	// Centre the shape in the room that is left (the middle placement
	// horizontally, the middle of its vertical range), or as near the target
	// as it fits.
	let { tx, lo, hi } = found[Math.floor((found.length - 1) / 2)];
	let ty = (lo + hi) / 2;
	if (target) {
		const middleX = (scale * (minX + maxX)) / 2;
		const middleY = (scale * (minY + maxY)) / 2;
		({ tx, lo, hi } = found.reduce((best, p) =>
			Math.abs(p.tx + middleX - target.x) < Math.abs(best.tx + middleX - target.x) ? p : best
		));
		ty = Math.min(Math.max(target.y - middleY, lo), hi);
	}
	return {
		center: [lngOf((width / 2 - tx) / scale), latOf((height / 2 - ty) / scale)],
		zoom: low
	};
};
