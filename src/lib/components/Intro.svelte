<script>
	import { asset } from '$app/paths';
	import { page } from '$app/state';
	import ContinentLinks from './ContinentLinks.svelte';
	import NorwayTotal from './NorwayTotal.svelte';
	import { scrollHint } from '#lib/scroll-hint.js';
</script>

<section class="intro scroll-hint" {@attach scrollHint} id="intro" aria-labelledby="intro-title">
	<h2 class="intro-title" id="intro-title">Foreign/Aid/Kit<span aria-hidden="true">&reg;</span></h2>
	<p class="paragraph-welcome">
		Welcome to Foreign Aid Kit. This kit is made with the purpose of making Norway's foreign aid transactions and
		foreign aid spending more transparent.
	</p>

	<div class="intro-grid">
		<div class="img-text-container">
			<img
				src={asset('images/timeseries-graph.jpg')}
				alt="Example: a yellow line chart of aid per year."
				width="308"
				height="182"
			/>
			<p class="intro-explanation">
				You will see a time-series graph showing foreign aid from Norway to the chosen continent over time.
			</p>
		</div>
		<div class="img-text-container">
			<img
				src={asset('images/total-aid.jpg')}
				alt="Example: the total aid amount shown for Tanzania."
				width="308"
				height="182"
			/>
			<p class="intro-explanation">
				Click on a country, or choose it in the country list, and the aid amount transferred to it from
				Norway will appear.
			</p>
		</div>
	</div>

	<!-- Norway's total stands to the right of the continent choice. -->
	<div class="intro-bottom">
		<div class="choose-continent">
			<h3 class="choose-continent-headline" id="choose-continent">Choose continent</h3>
			<ContinentLinks labelledby="choose-continent" />
		</div>

		{#if page.data.total}
			<div class="intro-total">
				<NorwayTotal total={page.data.total} />
			</div>
		{/if}
	</div>
</section>

<style>
	/* Sized to fit on the screen without scrolling: about 46rem wide, and the
	   example pictures shrink on low screens. */
	.intro {
		position: absolute;
		top: 45px;
		left: 50%;
		transform: translateX(-50%);
		width: min(46rem, calc(100% - 280px));
		max-height: calc(100dvh - 90px);
		overflow-y: auto;
		display: flex;
		flex-direction: column;
		background: rgba(0, 0, 0, 0.8);
		border-radius: 5px;
		box-sizing: border-box;
		padding: 1.5rem 2.5rem 1.25rem;
		z-index: 2;
	}

	.intro p {
		line-height: 1.5rem;
	}

	.intro-title {
		color: rgb(180, 178, 178);
		margin: 0 0 clamp(0.75rem, 2.5dvh, 1.5rem);
		letter-spacing: 0.2rem;
		font-size: 2.3rem;
	}

	.intro-title span {
		color: white;
		font-size: 1.5rem;
		vertical-align: top;
		margin-left: 8px;
		font-weight: 400;
	}

	.paragraph-welcome {
		letter-spacing: 0.05rem;
	}

	/* Air above and below the examples; less on low screens, so the panel
	   still fits without scrolling. */
	.intro-grid {
		display: grid;
		grid-template-columns: repeat(2, 1fr);
		gap: 2.5rem;
		padding: clamp(1.25rem, 5dvh, 2.75rem) 0;
	}

	.img-text-container {
		display: flex;
		flex-direction: column;
		align-items: flex-start;
	}

	img {
		display: block;
		width: auto;
		max-width: 100%;
		height: auto;
		max-height: min(182px, 20dvh);
	}

	.intro-explanation {
		font-size: 0.9rem;
		margin-top: 0.75em;
	}

	.intro-bottom {
		display: flex;
		flex-wrap: wrap;
		align-items: flex-start;
		justify-content: space-between;
		gap: 0.75rem 2rem;
	}

	.choose-continent-headline {
		color: gold;
		font-size: 1rem;
		font-weight: 300;
		margin: 0;
		padding: 0.3em 0;
		letter-spacing: 0.05rem;
	}

	.intro-total {
		padding-top: 0.3em;
	}

	/* Between the toolbar on the left and the zoom buttons on the right. */
	@media (max-width: 900px) {
		.intro {
			left: 135px;
			transform: none;
			width: calc(100% - 191px);
			padding: 1.25rem 1.5rem 1rem;
		}
	}

	/* Low and narrow screens: smaller pictures beside their text. */
	@media (max-width: 760px), (max-height: 640px) {
		.intro-grid {
			grid-template-columns: 1fr;
			gap: 0.75rem;
			padding: clamp(1rem, 3dvh, 1.75rem) 0;
		}

		.img-text-container {
			flex-direction: row;
			align-items: center;
			gap: 0.75rem;
		}

		img {
			width: 7.5rem;
			max-height: none;
			flex-shrink: 0;
		}

		.intro-explanation {
			margin-top: 0;
			line-height: 1.25rem !important;
		}
	}

	@media (max-width: 760px) {
		/* Below the toolbar and the zoom buttons. */
		.intro {
			top: 116px;
			left: 1rem;
			width: calc(100% - 2rem);
			max-height: calc(100dvh - 128px);
			padding: 1rem;
		}

		.intro-title {
			font-size: 1.7rem;
			letter-spacing: 0.1rem;
			margin-bottom: 0.5rem;
		}

		.intro p.paragraph-welcome {
			line-height: 1.4rem;
		}

		/* The links stack, so the total still fits to their right. */
		.intro-bottom {
			flex-wrap: nowrap;
			gap: 1.5rem;
		}

		.choose-continent :global(ul) {
			flex-direction: column;
		}
	}
</style>
