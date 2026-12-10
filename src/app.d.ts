// See https://svelte.dev/docs/kit/types#app.d.ts
declare global {
	/** Public Mapbox token, injected at build time by vite.config.js. */
	const __MAPBOX_TOKEN__: string;
	namespace App {}
}

export {};
