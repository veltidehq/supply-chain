<!-- Checking band (DESIGN.md checking-band): while software waits its turn, new vulnerability data is applied or licences are read or judged, determinate progress and an estimate in words; never a spinner or a modal. -->
<script lang="ts">
	import { home } from '$lib/messages/home';

	let {
		checked,
		total,
		waiting,
		percent,
		estimate,
		rechecking,
		licensing,
		judging
	}: {
		checked: number;
		total: number;
		waiting: number;
		/** Story 4.2: the software a re-evaluation still rechecks; absent when none runs. */
		rechecking?: number;
		/** Story 7.1: the software whose licences are still to be read, once nothing else is left; `checked` and `total` then count those. */
		licensing?: number;
		/** Story 7.3: the software whose licences the current policy has not judged, once nothing else is left; `checked` and `total` then count those. */
		judging?: number;
		/** Rounded down, as the words say it. */
		percent: number;
		/** The estimate in words; absent when the server has none. */
		estimate?: string;
	} = $props();

	const progress = $derived(
		(licensing === undefined ? home.progress : home.licencesProgress)(checked, total, percent)
	);
	// Software waiting its turn comes first; a re-check or licences alone get their own words.
	const heading = $derived.by(() => {
		if (licensing !== undefined) return home.readingLicences(licensing);
		if (judging !== undefined) return home.judgingLicences(judging);
		if (waiting === 0 && rechecking !== undefined) return home.rechecking(rechecking);
		return home.checking(waiting);
	});
</script>

<!-- theme.css stops the bar's transition under reduced motion. -->
<div class="bg-paper px-list-gutter py-5" data-checking-band>
	<p class="text-15 font-semibold text-text">
		{heading}
		{#if estimate}
			<span class="font-normal text-text-2">{estimate}</span>
		{/if}
	</p>
	<div
		role="progressbar"
		aria-label={licensing === undefined && judging === undefined
			? home.checkingProgress
			: home.licencesProgressLabel}
		aria-valuemin={0}
		aria-valuemax={total}
		aria-valuenow={checked}
		aria-valuetext={progress}
		class="mt-3 h-2 w-full overflow-hidden rounded-full bg-forest-wash"
	>
		<div
			class="h-full rounded-full bg-forest-ink transition-[width] duration-500"
			style:width="{percent}%"
		></div>
	</div>
	<!-- Polite status on the progress line only, so each poll reads the new numbers, not the band. -->
	<p role="status" aria-live="polite" class="mt-2 text-14 text-text-2">{progress}</p>
	<p class="mt-1 text-14 text-text-2">{home.keepWorking}</p>
</div>
