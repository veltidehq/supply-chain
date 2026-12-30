<!-- The list reading of a fingerprint's answer (UX-DR23): its findings in their groups, actively exploited first, each with its review status there. -->
<script lang="ts">
	import GroupMarker from '$lib/design/GroupMarker.svelte';
	import { byGroup, type FindingRow } from '$lib/exposure/fingerprint';
	import IssueRow from '$lib/issues/IssueRow.svelte';
	import type { Answer } from '$lib/exposure/ask';
	import { noRowsWords } from '$lib/exposure/answer';
	import { number } from '$lib/messages/home';

	let {
		answer,
		rows,
		selectedId,
		complete,
		href
	}: {
		answer: Answer;
		rows: FindingRow[];
		selectedId?: string;
		complete: boolean;
		href: (id: string) => string;
	} = $props();
</script>

<div data-exposure-list>
	{#each byGroup(rows) as { group, rows: inGroup } (group)}
		<h2
			class="flex items-center gap-2 px-list-gutter pt-5 pb-2 text-14 font-semibold text-text"
			data-group
		>
			<GroupMarker {group} heading />
			{#if complete}
				<span class="font-normal text-text-3">{number(answer.counts.groups[group])}</span>
			{/if}
		</h2>
		{#each inGroup as { issue } (issue.id)}
			<IssueRow
				row={issue}
				href={href(issue.id)}
				surface="exposure"
				current={issue.id === selectedId}
			/>
		{/each}
	{/each}
	{#if complete && rows.length === 0}
		<p class="px-list-gutter py-5 text-14 text-text-2">{noRowsWords(answer)}</p>
	{/if}
</div>
