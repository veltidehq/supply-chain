<!-- The Export row of a complete answer (Story 6.5): in the order of the table; an answer that is too old to export is asked for again, and the row says so. -->
<script lang="ts">
	import { useQueryClient } from '@tanstack/svelte-query';
	import ExportRow from '$lib/exports/ExportRow.svelte';
	import { FORMATS, PAPERS, type Format, type Paper } from '$lib/exports/exports';
	import { askAgain, type Answer, type Order } from '$lib/exposure/ask';
	import { exporting } from '$lib/messages/exports';

	let {
		q,
		answer,
		order
	}: { q: string; /** Absent until it is complete. */ answer?: Answer; order?: Order } = $props();

	const queryClient = useQueryClient();
	// Here and not in the row, which goes away while the question is asked.
	let tooOld = $state<string>();
	let format = $state<Format>(FORMATS[0]);
	let paper = $state<Paper>(PAPERS[0]);
</script>

{#if answer}
	<ExportRow
		of={{
			view: 'exposure',
			query_id: answer.id,
			...(order ? { software_sort: order.by, software_descending: order.descending } : {})
		}}
		report
		note={tooOld === q ? exporting.tooOld : undefined}
		bind:format
		bind:paper
		made={() => (tooOld = undefined)}
		gone={(of) => {
			// The reader can have another question by now, whose answer is not too old.
			if (of.query_id !== answer?.id) return;
			tooOld = q;
			void askAgain(queryClient, q);
		}}
	/>
{/if}
