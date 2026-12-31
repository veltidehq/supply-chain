<!-- The licence of a package (UX-DR9): the scale icon and its SPDX ID or declared text, always in text-2, never a severity colour. -->
<script lang="ts">
	import Scale from '@lucide/svelte/icons/scale';

	let { value }: { value: string } = $props();

	// A declared licence can be a whole text: one line of it, and all of it on a click.
	const LONG = 100;
</script>

<span class="flex max-w-full items-start gap-1.5 text-14 text-text-2" data-licence>
	<Scale class="mt-0.5 size-4 shrink-0 text-text-2" aria-hidden="true" />
	{#if value.length > LONG}
		<details class="group min-w-0">
			<summary class="line-clamp-1 cursor-pointer break-all group-open:line-clamp-none">
				{value}
			</summary>
		</details>
	{:else}
		<span class="min-w-0 break-words">{value}</span>
	{/if}
</span>
