<script>
	import { page } from '$app/state';

	const OECD_DAC2A =
		'https://data-explorer.oecd.org/vis?df[ds]=dsDisseminateFinalDMZ&df[id]=DSD_DAC2%40DF_DAC2A&df[ag]=OECD.DCD.FSD';
</script>

<p class="source">
	Source: <a href={OECD_DAC2A}>OECD, DAC2A: Aid (ODA) disbursements to countries and regions</a>, current USD, retrieved {page
		.data.fetchedAt}. Country borders:
	<a href="https://www.naturalearthdata.com/">Natural Earth</a>.
</p>

<style>
	.source {
		margin: 0;
		padding: 0.75em 2.1rem 1em;
		font-size: 0.8rem;
		line-height: 1.4;
		color: #d0d0d0;
	}

	.source a {
		color: inherit;
		text-decoration: underline;
		text-underline-offset: 0.15em;
	}

	@media (max-width: 760px) {
		.source {
			padding: 0.75em 1rem 1em;
		}
	}
</style>
