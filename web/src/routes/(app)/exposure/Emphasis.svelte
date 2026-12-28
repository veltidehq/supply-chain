<!-- A sentence of the answer whose numbers stand out (DESIGN.md Exposure header). -->
<script lang="ts">
	import { emphasis } from '$lib/messages/exposure';

	let { text }: { text: string } = $props();
</script>

<!-- prettier-ignore -->
<span>{#each emphasis(text) as part, at (at)}{#if part.strong}<b class="font-semibold">{part.text}</b>{:else}{part.text}{/if}{/each}</span>
