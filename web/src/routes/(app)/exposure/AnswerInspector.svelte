<!-- The inspector of the selection of an answer (EXPERIENCE Exposure): a finding of a fingerprint, else the software; a fingerprint's own software has no finding of its own to review. -->
<script lang="ts">
	import type { SoftwareRow } from '$lib/exposure/answer';
	import type { Answer } from '$lib/exposure/ask';
	import type { FindingRow } from '$lib/exposure/fingerprint';
	import FindingInspector from './FindingInspector.svelte';
	import SoftwareInspector from './SoftwareInspector.svelte';

	let {
		answer,
		row,
		finding,
		reviewer,
		now,
		marked = false
	}: {
		answer: Answer;
		row?: SoftwareRow;
		finding?: FindingRow;
		reviewer: boolean;
		now: number;
		/** It is the selected node of the map. */
		marked?: boolean;
	} = $props();

	const centre = $derived(answer.query.kind === 'digest' ? answer.software.items[0] : undefined);
</script>

{#if centre && finding}
	<FindingInspector row={finding} software={centre.software.id} {reviewer} {marked} />
{:else if centre}
	<SoftwareInspector {answer} row={centre} {reviewer} {now} centre {marked} />
{:else if row}
	<SoftwareInspector {answer} {row} {reviewer} {now} {marked} />
{/if}
