<script>
	import { formatMillions } from '#lib/format.js';

	/** @type {{ total: { total: number, firstYear: number, lastYear: number } }} */
	let { total } = $props();
</script>

<div class="norway-total">
	<p class="total-aid-received">
		<span class="total-aid">Aid Given</span> by Norway from {total.firstYear} to {total.lastYear}:
	</p>
	<p class="total-aid-amount">{formatMillions(total.total)} million USD</p>
</div>

<style>
	p {
		margin: 0;
	}

	.total-aid-received {
		padding-bottom: 10px;
	}

	.total-aid {
		color: gold;
	}

	.total-aid-amount {
		color: greenyellow;
		font-size: 1.5rem;
	}
</style>
