<!-- Where a fingerprint runs (EXPERIENCE Exposure): one line for each workload with its copies, whether we know the software or not. -->
<script lang="ts">
	import { placeWords, type Place } from '$lib/exposure/answer';
	import { ids } from '$lib/exposure/map';
	import type { RunningCopy } from '$lib/exposure/neighbours';
	import { exposureMap } from '$lib/messages/exposure-map';
	import { number } from '$lib/messages/home';
	import { software } from '$lib/messages/software';

	let {
		places,
		copies = []
	}: { places: Place[]; /** The copies by name that were read. */ copies?: RunningCopy[] } =
		$props();

	/** "payments-api-7c9f, payments-api-4b21 and 5 more" */
	function named(place: Place): string | undefined {
		const here = copies.filter((copy) => ids.place({ ...copy, copies: 0 }) === ids.place(place));
		if (here.length === 0) return undefined;
		return exposureMap.podNames(
			here.map(({ pod }) => pod),
			Math.max(0, place.copies - here.length)
		);
	}

	const uid = $props.id();
</script>

<section
	aria-labelledby="places-{uid}"
	class="border-y border-rule px-list-gutter py-5"
	data-places
>
	<h2 id="places-{uid}" class="pb-2 text-14 font-semibold text-text">
		{software.whereItRuns}
		<span class="font-normal text-text-3">{number(places.length)}</span>
	</h2>
	<ul class="flex flex-col gap-1 text-14 wrap-anywhere text-text">
		{#each places as place, at (at)}
			{@const names = named(place)}
			<li>
				{placeWords(place)}
				<span class="text-text-3">{software.locationCopies(place.copies)}</span>
				{#if names}<span class="block text-13 text-text-2" data-pod-names>{names}</span>{/if}
			</li>
		{/each}
	</ul>
</section>
