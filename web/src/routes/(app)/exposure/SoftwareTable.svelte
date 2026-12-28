<!-- The table reading of an answer (UX-DR23, DESIGN.md Table): the same rows and selection as the list; the headers sort the whole answer on the server, not the page. -->
<script lang="ts">
	import ArrowDown from '@lucide/svelte/icons/arrow-down';
	import ArrowUp from '@lucide/svelte/icons/arrow-up';
	import ExploitedText from '$lib/design/ExploitedText.svelte';
	import SeverityMarker from '$lib/design/SeverityMarker.svelte';
	import StatusChip from '$lib/design/StatusChip.svelte';
	import type { Answer, Order } from '$lib/exposure/ask';
	import {
		copiesOf,
		deployedWords,
		exploitedAt,
		noFindingWords,
		reported,
		reviewAt,
		whereCell,
		worst,
		type SoftwareRow
	} from '$lib/exposure/answer';
	import type { SortColumn } from '$lib/exposure/question';
	import { exposure } from '$lib/messages/exposure';
	import { number } from '$lib/messages/home';
	import { GROUP_WORDS } from '$lib/messages/issues';

	let {
		answer,
		rows,
		selectedId,
		order,
		sort,
		busy,
		label,
		now,
		href
	}: {
		answer: Answer;
		rows: SoftwareRow[];
		selectedId?: string;
		order?: Order;
		/** Absent while the question runs: its rows are not the whole answer. */
		sort?: (order: Order) => void;
		/** Another page or order loads; the rows are the last ones. */
		busy: boolean;
		label: string;
		now: number;
		href: (id: string) => string;
	} = $props();

	const known = $derived(reported(answer));
	const COLUMNS = Object.keys(exposure.columns) as SortColumn[];
	/** The columns whose first click asks for the most: copies, the worst severity, deployed. */
	const MOST_FIRST: readonly SortColumn[] = ['copies', 'severity', 'deployed'];

	const chosen = (by: SortColumn) => order?.by === by;
	const choose = (by: SortColumn) =>
		sort?.({ by, descending: chosen(by) ? !order?.descending : MOST_FIRST.includes(by) });
	const direction = (by: SortColumn) => {
		if (!chosen(by)) return undefined;
		return order?.descending ? 'descending' : 'ascending';
	};
	const cell = 'px-4 py-table-cell-y align-top first:pl-detail-cell-x last:pr-detail-cell-x';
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
	<table class="w-full min-w-3xl border-collapse text-left text-14" aria-busy={busy}>
		<thead class="bg-paper text-13 text-text-2">
			<tr>
				{#each COLUMNS as by (by)}
					<th
						scope="col"
						aria-sort={direction(by)}
						class={['font-medium', cell, by === 'copies' && 'text-right']}
					>
						{#if sort}
							<button
								type="button"
								class="inline-flex items-center gap-1 rounded-xs font-medium whitespace-nowrap hover:text-text"
								onclick={() => choose(by)}
							>
								{exposure.columns[by]}
								{#if chosen(by)}
									{@const Arrow = order?.descending ? ArrowDown : ArrowUp}
									<Arrow class="size-3.5" aria-hidden="true" />
								{/if}
							</button>
						{:else}
							{exposure.columns[by]}
						{/if}
					</th>
				{/each}
			</tr>
		</thead>
		<tbody>
			{#each rows as row (row.software.id)}
				{@const current = row.software.id === selectedId}
				{@const severity = worst(row)}
				{@const review = reviewAt(row)}
				{@const quiet = current ? 'text-sage' : 'text-text-2'}
				<tr
					class={[
						'relative border-t',
						current ? 'border-forest bg-forest text-on-forest' : 'border-rule hover:bg-row-hover'
					]}
					data-exposure-row
				>
					<th scope="row" class={['font-semibold', cell]}>
						<!-- eslint-disable svelte/no-navigation-without-resolve -- the page passes a resolved path with its query -->
						<!-- The link covers its row, so the whole row selects. -->
						<a
							href={href(row.software.id)}
							data-sveltekit-noscroll
							data-sveltekit-keepfocus
							aria-current={current ? 'true' : undefined}
							class={[
								'wrap-anywhere after:absolute after:inset-0',
								current && 'bg-forest focus-visible:outline-lime'
							]}
						>
							<!-- eslint-enable svelte/no-navigation-without-resolve -->
							{row.software.name}
						</a>
					</th>
					<td class={['wrap-anywhere', cell, quiet]}>{row.software.version}</td>
					<td class={cell}>{deployedWords(row, known)}</td>
					<td class={['wrap-anywhere', cell, quiet]}>{whereCell(row, known, now)}</td>
					<td class={['text-right', cell]}>
						{known ? number(copiesOf(row)) : exposure.notKnown}
					</td>
					<td class={cell}>
						<span class="flex flex-col items-start gap-1">
							{#if severity === 'licence'}
								{GROUP_WORDS.licence}
							{:else if severity}
								<SeverityMarker level={severity} selected={current} />
							{:else}
								<span class={quiet}>{noFindingWords(row)}</span>
							{/if}
							{#if exploitedAt(row)}<ExploitedText selected={current} />{/if}
						</span>
					</td>
					<td class={cell}>
						{#if review && 'status' in review}
							<StatusChip status={review.status} selected={current} />
						{:else if review}
							<span class={quiet}>{review.words}</span>
						{/if}
					</td>
				</tr>
			{/each}
		</tbody>
	</table>
</div>
