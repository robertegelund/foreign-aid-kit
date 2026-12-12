import js from '@eslint/js';
import prettier from 'eslint-config-prettier';
import svelte from 'eslint-plugin-svelte';
import globals from 'globals';

export default [
	{ ignores: ['build/', '.svelte-kit/', 'node_modules/', 'test-results/', 'playwright-report/'] },
	js.configs.recommended,
	...svelte.configs.recommended,
	prettier,
	...svelte.configs.prettier,
	{
		languageOptions: {
			globals: { ...globals.browser, ...globals.node, __MAPBOX_TOKEN__: 'readonly' }
		},
		rules: {
			// The Maps in WorldMap.svelte are caches for the map and must not trigger updates.
			'svelte/prefer-svelte-reactivity': 'off'
		}
	}
];
