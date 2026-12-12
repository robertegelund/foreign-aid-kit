import { expect, test } from '@playwright/test';
import { fitPoints, mercatorX, mercatorY } from '../src/lib/fit.js';

/** Border points of a lng/lat polygon, as fitPoints wants them. @param {[number, number][]} ring */
const points = (ring) => ring.flatMap(([lng, lat]) => [mercatorX(lng), mercatorY(lat)]);

/** Screen positions of the points for a fit result. @param {number[]} pts @param {{ center: [number, number], zoom: number }} fit */
const project = (pts, { center, zoom }, width = 1000, height = 800) => {
	const scale = 512 * 2 ** zoom;
	const cx = mercatorX(center[0]);
	const cy = mercatorY(center[1]);
	const out = [];
	for (let i = 0; i < pts.length; i += 2) {
		out.push({ x: (pts[i] - cx) * scale + width / 2, y: (pts[i + 1] - cy) * scale + height / 2 });
	}
	return out;
};

// An L-shaped "continent": a tall western part and an eastern arm along the
// top, which can reach over the panel in the bottom-right corner.
const shape = points([
	[0, 0],
	[10, 0],
	[10, 30],
	[30, 30],
	[30, 40],
	[0, 40]
]);
const panel = { left: 600, right: 1000, top: 300, bottom: 800 };
const toolbar = { left: 20, right: 80, top: 20, bottom: 200 };
const screen = { width: 1000, height: 800, margin: 16, top: [toolbar], bottom: [panel] };

test('a fitted shape stays on screen and clear of the panel and toolbar', () => {
	const fit = /** @type {{ center: [number, number], zoom: number }} */ (fitPoints(shape, screen));
	expect(fit).not.toBeNull();
	for (const { x, y } of project(shape, fit)) {
		expect(x).toBeGreaterThanOrEqual(16 - 0.5);
		expect(x).toBeLessThanOrEqual(1000 - 16 + 0.5);
		expect(y).toBeGreaterThanOrEqual(16 - 0.5);
		expect(y).toBeLessThanOrEqual(800 - 16 + 0.5);
		if (x >= panel.left - 16) expect(y).toBeLessThanOrEqual(panel.top - 16 + 0.5);
		if (x <= toolbar.right + 16) expect(y).toBeGreaterThanOrEqual(toolbar.bottom + 16 - 0.5);
	}
});

test('the shape is zoomed in further than a plain bounding box allows', () => {
	const fit = /** @type {{ zoom: number }} */ (fitPoints(shape, screen));
	// A bounding box would have to fit beside the toolbar and left of the panel.
	const box = points([
		[0, 0],
		[30, 40]
	]);
	const boxFit = /** @type {{ zoom: number }} */ (
		fitPoints(box, { ...screen, top: [{ ...toolbar, bottom: 800 }], bottom: [{ ...panel, top: 0 }] })
	);
	expect(fit.zoom).toBeGreaterThan(boxFit.zoom + 0.1);
});

test('a target centres the shape where it fits', () => {
	const square = points([
		[0, 0],
		[1, 0],
		[1, 1],
		[0, 1]
	]);
	const fit = /** @type {{ center: [number, number], zoom: number }} */ (
		fitPoints(square, {
			width: 1000,
			height: 800,
			margin: 64,
			top: [],
			bottom: [],
			maxZoom: 6,
			target: { x: 300, y: 400 }
		})
	);
	expect(fit.zoom).toBe(6);
	const projected = project(square, fit);
	const xs = projected.map((p) => p.x);
	const ys = projected.map((p) => p.y);
	expect((Math.min(...xs) + Math.max(...xs)) / 2).toBeCloseTo(300, -1);
	expect((Math.min(...ys) + Math.max(...ys)) / 2).toBeCloseTo(400, -1);
});

test('a wider side margin keeps the shape further from the edges than from the top and bottom', () => {
	const wide = { ...screen, bottom: [], top: [], marginX: 64 };
	const fit = /** @type {{ center: [number, number], zoom: number }} */ (fitPoints(shape, wide));
	expect(fit).not.toBeNull();
	const xs = project(shape, fit).map((p) => p.x);
	const ys = project(shape, fit).map((p) => p.y);
	expect(Math.min(...xs)).toBeGreaterThanOrEqual(64 - 0.5);
	expect(Math.max(...xs)).toBeLessThanOrEqual(1000 - 64 + 0.5);
	expect(Math.min(...ys)).toBeGreaterThanOrEqual(16 - 0.5);
	expect(Math.max(...ys)).toBeLessThanOrEqual(800 - 16 + 0.5);
});
