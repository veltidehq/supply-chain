<!-- The findings of an answer as a table (UX-DR23, UX-DR34), in their groups: with the package they come from, the severity and the review status, which is that at the software of a fingerprint, else that of the whole finding. -->
<script lang="ts">
	import ExploitedText from '$lib/design/ExploitedText.svelte';
	import GroupMarker from '$lib/design/GroupMarker.svelte';
	import SeverityMarker from '$lib/design/SeverityMarker.svelte';
	import StatusChip from '$lib/design/StatusChip.svelte';
	import type { Answer } from '$lib/exposure/ask';
	import { noRowsWords } from '$lib/exposure/answer';
	import { byGroup, type FindingRow } from '$lib/exposure/fingerprint';
	import { statusAt } from '$lib/issues/issues';
	import { exposure } from '$lib/messages/exposure';
	import { number } from '$lib/messages/home';
	import { GROUP_WORDS, issues } from '$lib/messages/issues';

	let {
		answer,
		rows,
		selectedId,
		complete,
		busy = false,
		label,
		href
	}: {
		answer: Answer;
		rows: FindingRow[];
		selectedId?: string;
		complete: boolean;
		/** Another page loads; the rows are the last ones. */
		busy?: boolean;
		label: string;
		href: (row: FindingRow) => string;
	} = $props();

	const digest = $derived(answer.query.kind === 'digest');
	const cell = 'px-4 py-table-cell-y align-top first:pl-detail-cell-x last:pr-detail-cell-x';
	const HEADERS = [
		exposure.finding,
		exposure.package,
		exposure.columns.severity,
		issues.exploited,
		exposure.columns.review
	];
</script>

<!-- Focusable, so that the keyboard can scroll a wide table at a narrow width. -->
<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
<div
	role="region"
	aria-label={label}
	tabindex="0"
	class="overflow-x-auto border-b border-rule -outline-offset-2"
	data-exposure-table
>
	<table class="w-full min-w-2xl border-collapse text-left text-14" aria-busy={busy}>
		<thead class="bg-paper text-13 text-text-2">
			<tr>
				{#each HEADERS as header (header)}
					<th scope="col" class={['font-medium', cell]}>{header}</th>
				{/each}
			</tr>
		</thead>
		{#each byGroup(rows) as { group, rows: inGroup } (group)}
			<tbody data-group>
				<tr class="border-t border-rule">
					<th scope="rowgroup" colspan={HEADERS.length} class={['font-semibold text-text', cell]}>
						<span class="inline-flex items-center gap-2">
							<GroupMarker {group} heading />
							{#if complete}
								<span class="font-normal text-text-3">{number(answer.counts.groups[group])}</span>
							{/if}
						</span>
					</th>
				</tr>
				{#each inGroup as row (row.issue.id)}
					{@const { issue } = row}
					{@const current = issue.id === selectedId}
					<tr
						class={[
							'relative border-t',
							current ? 'border-forest bg-forest text-on-forest' : 'border-rule hover:bg-row-hover'
						]}
						data-exposure-row
					>
						<th scope="row" class={['font-mono text-13 font-normal', cell]}>
							<!-- eslint-disable svelte/no-navigation-without-resolve -- the page passes a resolved path with its query -->
							<a
								href={href(row)}
								data-sveltekit-noscroll
								data-sveltekit-keepfocus
								aria-current={current ? 'true' : undefined}
								class={[
									'wrap-anywhere after:absolute after:inset-0',
									current && 'bg-forest focus-visible:outline-lime'
								]}
							>
								<!-- eslint-enable svelte/no-navigation-without-resolve -->
								{issue.vulnerability_id}
							</a>
						</th>
						<td class={['wrap-anywhere', cell]}>
							{issue.package.name}
							<span class={current ? 'text-sage' : 'text-text-3'}>{issue.package.version}</span>
						</td>
						<td class={cell}>
							{#if issue.severity}
								<SeverityMarker level={issue.severity} selected={current} />
							{:else}
								{GROUP_WORDS.licence}
							{/if}
						</td>
						<td class={cell}>
							{#if issue.kev}<ExploitedText selected={current} />{:else}{exposure.no}{/if}
						</td>
						<td class={cell}>
							{#if digest}
								<StatusChip status={statusAt(issue)} selected={current} />
							{:else}
								<StatusChip
									status={issue.triage_status}
									mixed={issue.mixed}
									places={issue.places}
									selected={current}
								/>
							{/if}
						</td>
					</tr>
				{/each}
			</tbody>
		{/each}
	</table>
	{#if complete && rows.length === 0}
		<p class="px-detail-cell-x py-5 text-14 text-text-2">{noRowsWords(answer)}</p>
	{/if}
</div>
