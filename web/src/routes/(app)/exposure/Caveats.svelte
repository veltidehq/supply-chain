<!-- How we know, and what the answer does not cover (UX-DR15): the sources, the unchecked software, then every caveat of the answer as the server wrote it. -->
<script lang="ts">
	import type { Answer } from '$lib/exposure/ask';
	import { sourceWords, unchecked } from '$lib/exposure/answer';
	import { exposure } from '$lib/messages/exposure';

	let { answer, map = false }: { answer: Answer; /** The map stands above it. */ map?: boolean } =
		$props();

	const waiting = $derived(unchecked(answer));
	const caveats = $derived(answer.provenance.caveats);
	const covers = $derived(waiting > 0 && answer.query.kind !== 'digest');
</script>

{#if !map || covers || caveats.length > 0}
	<section
		aria-label={exposure.howWeKnow}
		class="flex max-w-[80ch] flex-col gap-2 px-detail-cell-x py-detail-cell-y text-14 wrap-anywhere text-text-2"
		data-caveats
	>
		<!-- Under a map the inspector says it. -->
		{#if !map}<p class="text-text">{sourceWords(answer) ?? exposure.howWeKnow}</p>{/if}
		{#if covers}
			<p>{exposure.covers(waiting, answer.progress.total, map)}</p>
		{/if}
		{#if caveats.length > 0}
			<ul class="flex flex-col gap-1">
				{#each caveats as caveat, at (at)}<li data-caveat>{caveat}</li>{/each}
			</ul>
		{/if}
	</section>
{/if}
