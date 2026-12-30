<!-- The Export row of a complete answer (Story 6.5): in the order of the table; an answer that is too old to export is asked for again. -->
<script lang="ts">
	import { useQueryClient } from '@tanstack/svelte-query';
	import ExportRow from '$lib/exports/ExportRow.svelte';
	import { askAgain, type Answer, type Order } from '$lib/exposure/ask';

	let {
		q,
		answer,
		order
	}: { q: string; /** Absent until it is complete. */ answer?: Answer; order?: Order } = $props();

	const queryClient = useQueryClient();
</script>

<!-- Also without an answer, so that an export that runs while the question is asked again keeps its row. -->
<ExportRow
	of={answer && {
		view: 'exposure',
		query_id: answer.id,
		...(order ? { software_sort: order.by, software_descending: order.descending } : {})
	}}
	question={q}
	report
	askAgain={() => void askAgain(queryClient, q)}
/>
