<!-- The full-width header of Exposure (UX-DR23): the title and the question, the query button that opens ⌘K, the switch between the two readings, and the answer slot. -->
<script lang="ts">
	import type { Snippet } from 'svelte';
	import { usePaletteOpener } from '$lib/command/registry';
	import Kbd from '$lib/design/Kbd.svelte';
	import Segmented from '$lib/design/Segmented.svelte';
	import type { Reading } from '$lib/exposure/question';
	import { shell } from '$lib/messages/catalogue';
	import { exposure } from '$lib/messages/exposure';

	let {
		heading,
		subject,
		view,
		read,
		children
	}: {
		/** The title and the summary line. */
		heading: Snippet;
		/** What the question is about; absent without one. */
		subject?: { main: string; id?: string; mono?: string };
		view: Reading;
		/** Opens a reading; absent while there is nothing to read. */
		read?: (view: Reading) => void;
		/** The answer slot. */
		children: Snippet;
	} = $props();

	const openPalette = usePaletteOpener();
</script>

<div class="flex flex-col gap-6 px-list-gutter pt-9 pb-7">
	<div class="flex flex-wrap items-start justify-between gap-x-8 gap-y-4">
		<div class="max-w-full min-w-0">{@render heading()}</div>
		<div class="flex max-w-full flex-wrap items-center gap-3">
			<button
				type="button"
				class="inline-flex min-h-query-height max-w-full items-center gap-3 rounded-sm border border-field-border bg-paper px-4 py-2 text-left text-15 text-text hover:border-text-3"
				onclick={openPalette}
				data-query
			>
				<span class="min-w-0 wrap-anywhere">
					{#if subject}
						<span class="sr-only">{exposure.queryLabel}:</span>
						<span class="font-medium">{subject.main}</span>
						{#if subject.id}
							<span class="text-text-2">
								<span aria-hidden="true">·</span>
								{exposure.vulnerability} <span class="font-mono text-13">{subject.id}</span>
							</span>
						{/if}
						{#if subject.mono}
							<span class="font-mono text-13 text-text-2">{subject.mono}</span>
						{/if}
					{:else}
						{exposure.ask}
					{/if}
				</span>
				<Kbd aria-hidden="true" class="shrink-0">{shell.searchKey}</Kbd>
			</button>
			{#if read}
				<Segmented
					label={exposure.reading}
					options={[
						{ label: exposure.graph, pressed: view === 'graph', choose: () => read('graph') },
						{ label: exposure.table, pressed: view === 'table', choose: () => read('table') }
					]}
				/>
			{/if}
		</div>
	</div>
	{@render children()}
</div>
