import adapter from '@sveltejs/adapter-static';
import { sveltekit } from '@sveltejs/kit/vite';
import { defineConfig, loadEnv } from 'vite';

export default defineConfig(({ mode }) => {
	// MAPBOX_API_KEY comes from .env locally and from the repository secret in CI.
	// It is a public (pk.) token: it ends up in the client bundle by design, so
	// restrict it to the site's URLs in the Mapbox account.
	const env = loadEnv(mode, process.cwd(), '');

	return {
		plugins: [
			sveltekit({
				compilerOptions: {
					runes: ({ filename }) => (filename.split(/[/\\]/).includes('node_modules') ? undefined : true)
				},
				adapter: adapter(),
				// Small stylesheets go into the HTML, so the first paint waits for no extra requests.
				inlineStyleThreshold: 10_000,
				paths: {
					// Used for the canonical links in the prerendered pages.
					origin: 'https://robertegelund.github.io',
					// GitHub Pages serves the site from /foreign-aid-kit; set BASE_PATH there.
					base: /** @type {'' | `/${string}`} */ (env.BASE_PATH ?? '')
				}
			})
		],
		server: {
			// Fixed port (see compose.yaml). strictPort: fail instead of moving to
			// another port, which could be another project's.
			port: 5174,
			strictPort: true,
			// Set by docker compose: file events from a Windows or macOS host do
			// not always reach the container, so poll instead.
			watch: env.VITE_USE_POLLING ? { usePolling: true, interval: 300 } : undefined
		},
		build: {
			// mapbox-gl is large (~540 kB gzipped) but is lazy-loaded after the page renders.
			chunkSizeWarningLimit: 2000
		},
		define: {
			__MAPBOX_TOKEN__: JSON.stringify(env.MAPBOX_API_KEY ?? '')
		}
	};
});
