<!-- The software that an answer cannot cover, where its rows would be (UX-DR15). -->
<script lang="ts">
	import { resolve } from '$app/paths';
	import GapRow from '$lib/design/GapRow.svelte';
	import type { Answer } from '$lib/exposure/ask';
	import { unchecked } from '$lib/exposure/answer';
	import { exposure } from '$lib/messages/exposure';
	import { home } from '$lib/messages/home';

	let { answer, map }: { answer?: Answer; /** The map stands beside it. */ map: boolean } =
		$props();

	const waiting = $derived(answer ? unchecked(answer) : 0);
</script>

{#if waiting > 0}
	<GapRow
		count={waiting}
		sentence={exposure.gap(map)}
		href={resolve('/software')}
		linkLabel={home.seeInSoftware}
	/>
{/if}
