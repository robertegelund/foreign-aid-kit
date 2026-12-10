<script>
	import { asset } from '$app/paths';

	/** @type {{ onChooseAfrica: () => void }} */
	let { onChooseAfrica } = $props();
</script>

<section class="intro" id="intro" aria-labelledby="intro-title">
	<h2 class="intro-title" id="intro-title">Foreign/Aid/Kit<span aria-hidden="true">&reg;</span></h2>
	<p class="paragraph-welcome">
		Welcome to Foreign Aid Kit. This kit is made with the purpose of making foreign aid transactions and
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

	<div class="choose-continent">
		<h3 class="choose-continent-headline" id="choose-continent">Choose continent</h3>
		<ul aria-labelledby="choose-continent">
			<li><button type="button" class="choose-continent-africa" onclick={onChooseAfrica}>Africa</button></li>
		</ul>
	</div>
</section>

<style>
	.intro {
		position: absolute;
		top: 120px;
		left: 50%;
		transform: translateX(-50%);
		width: 55%;
		max-height: calc(100dvh - 160px);
		overflow-y: auto;
		display: flex;
		flex-direction: column;
		align-items: center;
		background: rgba(0, 0, 0, 0.8);
		border-radius: 5px;
		box-sizing: border-box;
		z-index: 2;
	}

	.intro p {
		line-height: 1.5rem;
	}

	.intro-title {
		color: rgb(180, 178, 178);
		padding: 1em 0 0 2.3em;
		margin: 0.67em 0;
		align-self: flex-start;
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
		padding: 1em 6.5em;
		letter-spacing: 0.05rem;
	}

	.intro-grid {
		display: grid;
		justify-content: center;
		width: 80%;
		grid-template-columns: repeat(2, 1fr);
		gap: 5em;
		padding: 3em;
		box-sizing: border-box;
	}

	img {
		width: 100%;
		height: auto;
	}

	.intro-explanation {
		font-size: 0.9rem;
		margin-top: 1em;
	}

	.choose-continent {
		align-self: flex-end;
		padding: 0 2em 2em 2em;
	}

	.choose-continent ul {
		list-style: none;
		margin: 0;
		padding: 0;
	}

	.choose-continent-headline {
		color: gold;
		font-size: 1rem;
		font-weight: 300;
		margin: 0;
		padding: 0.3em 2em;
		letter-spacing: 0.05rem;
	}

	.choose-continent-africa {
		font: inherit;
		background: none;
		border: none;
		color: greenyellow;
		cursor: pointer;
		padding: 0.3em 2em;
		min-height: 44px;
		letter-spacing: 0.05rem;
	}

	.choose-continent-africa:hover {
		text-transform: uppercase;
	}

	@media (max-width: 900px) {
		.intro {
			width: calc(100% - 2rem);
		}

		.paragraph-welcome {
			padding: 1em 2em;
		}

		.intro-grid {
			width: 100%;
			gap: 2em;
			padding: 1.5em 2em;
		}
	}

	@media (max-width: 760px) {
		.intro {
			top: 80px;
			max-height: calc(100dvh - 96px);
		}

		.intro-title {
			padding: 0.5em 0 0 1rem;
			font-size: 1.7rem;
			letter-spacing: 0.1rem;
		}

		.paragraph-welcome {
			padding: 0.5em 1rem;
		}

		.intro-grid {
			grid-template-columns: 1fr;
			padding: 1em 1rem;
		}

		.choose-continent {
			align-self: stretch;
			padding: 0 1rem 1.5em;
		}

		.choose-continent-headline,
		.choose-continent-africa {
			padding-left: 0;
		}
	}
</style>
