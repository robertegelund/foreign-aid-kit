import { defineConfig, devices } from '@playwright/test';

// The tests build the site under the same base path as GitHub Pages, with a
// dummy Mapbox token. Mapbox requests are answered by a stub style in the
// tests (see tests/helpers.js), so no real token or network is needed.
export default defineConfig({
	testDir: 'tests',
	fullyParallel: true,
	reporter: 'list',
	use: {
		baseURL: 'http://localhost:4173/foreign-aid-kit/',
		trace: 'retain-on-failure',
		launchOptions: { args: ['--use-angle=swiftshader', '--enable-unsafe-swiftshader'] },
		...(process.env.PLAYWRIGHT_CHANNEL ? { channel: process.env.PLAYWRIGHT_CHANNEL } : {})
	},
	projects: [
		{ name: 'desktop', use: { ...devices['Desktop Chrome'], viewport: { width: 1280, height: 800 } } },
		{ name: 'mobile', use: { ...devices['Pixel 7'], viewport: { width: 375, height: 812 } } }
	],
	webServer: {
		command: 'npm run build && npm run preview -- --port 4173 --strictPort',
		url: 'http://localhost:4173/foreign-aid-kit/',
		env: { BASE_PATH: '/foreign-aid-kit', MAPBOX_API_KEY: 'pk.eyJ1IjoidGVzdCIsImEiOiJ0ZXN0In0.dGVzdA' },
		reuseExistingServer: !process.env.CI,
		timeout: 180_000
	}
});
