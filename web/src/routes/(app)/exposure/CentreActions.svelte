<!-- What the inspector under a map ends with (UX-DR18, UX-DR24): on the centre "Show only this" and how to move the map, then how we know. -->
<script lang="ts">
	import type { Answer } from '$lib/exposure/ask';
	import { sourceWords } from '$lib/exposure/answer';
	import { exposureMap } from '$lib/messages/exposure-map';

	let {
		answer,
		only,
		centre = false
	}: {
		answer: Answer;
		/** The link to the centre without its trail; absent without one. */
		only?: string;
		/** The selected node is the centre of the map. */
		centre?: boolean;
	} = $props();

	const sources = $derived(sourceWords(answer));
</script>

{#if centre && only}
	<!-- eslint-disable svelte/no-navigation-without-resolve -- the page passes a resolved path with its query -->
	<a
		href={only}
		class="inline-flex min-h-button-height w-fit items-center rounded-sm border-b border-chip-hover bg-chip px-4 font-medium text-text hover:bg-chip-hover"
		data-sveltekit-noscroll
		data-show-only
	>
		<!-- eslint-enable svelte/no-navigation-without-resolve -->
		{exposureMap.showOnly}
	</a>
{/if}
{#if centre}
	<p class="max-w-[58ch] text-14 text-text-2" data-move-hint>{exposureMap.moveHint}</p>
{/if}
{#if sources}<p class="text-13 text-text-3" data-how-we-know>{sources}</p>{/if}
