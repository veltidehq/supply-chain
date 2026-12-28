<!-- Where a fingerprint runs (EXPERIENCE Exposure): one line for each workload with its copies, whether we know the software or not. -->
<script lang="ts">
	import { placeWords, type Place } from '$lib/exposure/answer';
	import { number } from '$lib/messages/home';
	import { software } from '$lib/messages/software';

	let { places }: { places: Place[] } = $props();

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
			<li>
				{placeWords(place)}
				<span class="text-text-3">{software.locationCopies(place.copies)}</span>
			</li>
		{/each}
	</ul>
</section>
