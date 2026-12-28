<!-- The Table reading of an answer (EXPERIENCE Exposure): its software, or the findings of a fingerprint, with the pager and what the table does not list. -->
<script lang="ts">
	import type { Snippet } from 'svelte';
	import { unchecked, type SoftwareRow } from '$lib/exposure/answer';
	import type { Answer, Order } from '$lib/exposure/ask';
	import type { FindingRow } from '$lib/exposure/fingerprint';
	import { exposure } from '$lib/messages/exposure';
	import FindingTable from './FindingTable.svelte';
	import SoftwareTable from './SoftwareTable.svelte';

	let {
		answer,
		software,
		findings,
		selectedId,
		complete,
		order,
		sort,
		busy,
		label,
		now,
		href,
		pager
	}: {
		answer: Answer;
		software: SoftwareRow[];
		findings: FindingRow[];
		selectedId?: string;
		complete: boolean;
		order?: Order;
		sort: (order: Order) => void;
		busy: boolean;
		label: string;
		now: number;
		href: (id: string) => string;
		pager: Snippet;
	} = $props();

	const waiting = $derived(unchecked(answer));
</script>

{#if answer.query.kind === 'digest'}
	<FindingTable {answer} rows={findings} {selectedId} {complete} {label} {href} />
	{@render pager()}
{:else}
	<SoftwareTable
		{answer}
		rows={software}
		{selectedId}
		{order}
		sort={complete ? sort : undefined}
		{busy}
		{label}
		{now}
		{href}
	/>
	{@render pager()}
	{#if waiting > 0 && complete}
		<p class="border-t border-rule px-detail-cell-x py-3 text-14 text-text-2" data-not-listed>
			{exposure.notListed(waiting)}
		</p>
	{/if}
{/if}
