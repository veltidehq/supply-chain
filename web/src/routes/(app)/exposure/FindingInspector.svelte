<!-- The inspector of a finding in a fingerprint's answer: what it is, then what to do. Open software is the lime action, because the answer is centred on that software. -->
<script lang="ts">
	import ExploitedText from '$lib/design/ExploitedText.svelte';
	import SeverityMarker from '$lib/design/SeverityMarker.svelte';
	import StatusChip from '$lib/design/StatusChip.svelte';
	import type { Answer } from '$lib/exposure/ask';
	import type { FindingRow } from '$lib/exposure/fingerprint';
	import { statusAt } from '$lib/issues/issues';
	import { GROUP_WORDS, issues } from '$lib/messages/issues';
	import MapSelected from './MapSelected.svelte';
	import WhatToDo from './WhatToDo.svelte';

	let {
		row,
		software,
		reviewer,
		marked = false,
		answer
	}: {
		row: FindingRow;
		software: string;
		reviewer: boolean;
		/** It is the selected node of the map. */
		marked?: boolean;
		answer: Answer;
	} = $props();

	const issue = $derived(row.issue);
</script>

{#snippet status()}<StatusChip status={statusAt(issue)} />{/snippet}

<section
	aria-label="{issue.package.name} {issue.package.version}"
	class="grid border-b border-rule lg:grid-cols-[3fr_2fr]"
	data-inspector
>
	<div class="flex flex-col gap-4 border-rule px-detail-cell-x py-detail-cell-y lg:border-r">
		<h2
			class="flex flex-wrap items-baseline gap-x-2 gap-y-1 text-20 font-semibold wrap-anywhere text-text"
		>
			{issue.package.name}
			<span class="font-normal text-text-3">{issue.package.version}</span>
			{#if marked}<MapSelected />{/if}
		</h2>
		{#if issue.sentence}
			<p class="max-w-[58ch] text-15 wrap-anywhere text-text-2">{issue.sentence.text}</p>
		{/if}
		<dl
			class="grid grid-cols-1 gap-x-4 gap-y-3 text-15 wrap-anywhere sm:grid-cols-[8rem_minmax(0,1fr)]"
		>
			<dt class="text-text-2">{issues.vulnerability}</dt>
			<dd class="font-mono text-14 text-text">{issue.vulnerability_id}</dd>
			<dt class="text-text-2">{issues.severity}</dt>
			<dd class="flex flex-wrap items-center gap-3 text-14">
				{#if issue.group === 'licence'}
					{GROUP_WORDS.licence}
				{:else}
					<SeverityMarker level={issue.group} />
				{/if}
				{#if issue.kev}<ExploitedText />{/if}
			</dd>
		</dl>
	</div>
	<WhatToDo
		finding={{
			id: issue.id,
			vulnerability_id: issue.vulnerability_id,
			status: statusAt(issue)
		}}
		{issue}
		claims={row.claims}
		{software}
		{reviewer}
		lime="software"
		{status}
		answer={marked ? answer : undefined}
	/>
</section>
