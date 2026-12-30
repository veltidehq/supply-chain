<!-- The Table reading of an answer (EXPERIENCE Exposure): its software, then the findings and the packages of a vulnerability or a package; or the findings of a fingerprint; with the inspector of the selected row and what else the map has. -->
<script lang="ts">
	import type { Snippet } from 'svelte';
	import InlineError from '$lib/design/InlineError.svelte';
	import Pager from '$lib/design/Pager.svelte';
	import { errorMessage } from '$lib/envelope';
	import { isDeployed, reported, unchecked, type SoftwareRow } from '$lib/exposure/answer';
	import { PAGE_SIZE, type Answer } from '$lib/exposure/ask';
	import type { FindingRow } from '$lib/exposure/fingerprint';
	import type { nearby } from '$lib/exposure/near.svelte';
	import type { ExposureState } from '$lib/exposure/question';
	import type { AnswerRows } from '$lib/exposure/selection.svelte';
	import { toFinding, toPackage, type TableRows } from '$lib/exposure/table-rows.svelte';
	import { exposure } from '$lib/messages/exposure';
	import { exposureMap } from '$lib/messages/exposure-map';
	import { number } from '$lib/messages/home';
	import AnswerInspector from './AnswerInspector.svelte';
	import FindingTable from './FindingTable.svelte';
	import NodeInspector from './NodeInspector.svelte';
	import PackagesInside from './PackagesInside.svelte';
	import PackageTable from './PackageTable.svelte';
	import RunningPlaces from './RunningPlaces.svelte';
	import SoftwareTable from './SoftwareTable.svelte';

	let {
		answer,
		rows,
		more,
		row,
		finding,
		near,
		complete,
		label,
		reviewer,
		now,
		select,
		href,
		pager
	}: {
		answer: Answer;
		rows: AnswerRows;
		/** The findings and the packages under the software. */
		more: TableRows;
		/** The selected software, and the selected finding of a fingerprint. */
		row?: SoftwareRow;
		finding?: FindingRow;
		near: ReturnType<typeof nearby>;
		complete: boolean;
		label: string;
		reviewer: boolean;
		now: number;
		/** The link that selects a row of the first list by its ID. */
		select: (id: string) => string;
		href: (change: Partial<ExposureState>) => string;
		pager: Snippet;
	} = $props();

	const uid = $props.id();
	const waiting = $derived(unchecked(answer));
	const digest = $derived(answer.query.kind === 'digest');
	const centre = $derived(
		digest || answer.query.kind === 'place' ? answer.software.items[0] : undefined
	);
	/** All deployed software was read, so what runs at a place is known. */
	const all = $derived(
		!reported(answer) ||
			(more.drawn?.software ?? []).filter(isDeployed).length >= (answer.counts.deployed ?? 0)
	);
	const elsewhere = $derived(more.selectedId !== undefined || more.pending);
</script>

{#snippet heading(id: string, name: string, count: number)}
	<h2
		id="{id}-{uid}"
		class="px-detail-cell-x pt-detail-cell-y pb-3 text-17 font-semibold text-text"
	>
		{name} <span class="font-normal text-text-3">{number(count)}</span>
	</h2>
{/snippet}

{#if digest}
	<FindingTable
		{answer}
		rows={rows.findings}
		selectedId={finding?.issue.id}
		{complete}
		{label}
		href={({ issue }) => select(issue.id)}
	/>
	{@render pager()}
{:else}
	<SoftwareTable
		{answer}
		rows={rows.software}
		selectedId={elsewhere ? undefined : row?.software.id}
		order={rows.order}
		sort={complete ? rows.sort : undefined}
		busy={rows.busy}
		{label}
		{now}
		href={select}
	/>
	{@render pager()}
	{#if waiting > 0 && complete}
		<p class="border-t border-rule px-detail-cell-x py-3 text-14 text-text-2" data-not-listed>
			{exposure.notListed(waiting)}
		</p>
	{/if}
{/if}
{#if more.answer}
	{@const { failure, paged, pages } = more.list}
	<section aria-labelledby="findings-{uid}" class="border-t border-rule" data-table-findings>
		{@render heading('findings', exposure.findings, more.answer.counts.findings)}
		{#if more.answer.counts.findings === 0}
			<p class="px-detail-cell-x pb-detail-cell-y text-14 text-text-2">{exposure.noneChecked}</p>
		{:else if failure}
			<InlineError message={errorMessage(failure.error)} onRetry={failure.retry} />
		{:else}
			<FindingTable
				answer={more.answer}
				rows={more.findings}
				selectedId={more.selectedId}
				{complete}
				busy={more.list.busy}
				label={exposure.findings}
				href={(one) => href(toFinding(one))}
			/>
			{#if paged}
				<Pager
					label={exposure.pagesOfFindings}
					total={paged.findings.page.total}
					shown={paged.findings.items.length}
					pageSize={PAGE_SIZE}
					next={paged.findings.page.next_cursor}
					bind:cursor={() => pages.cursor, (cursor) => more.list.turn({ cursor })}
					bind:visited={() => pages.visited, (visited) => more.list.turn({ visited })}
				/>
			{/if}
		{/if}
	</section>
	<section aria-labelledby="packages-{uid}" class="border-t border-rule" data-table-packages>
		{@render heading('packages', exposureMap.inside.package, more.answer.counts.packages)}
		<PackageTable
			answer={more.answer}
			runs={more.runs}
			selectedId={more.selectedId}
			href={(one) => href(toPackage(one))}
		/>
	</section>
{/if}
{#if more.node && more.node.subject.kind !== 'software' && more.drawn}
	<NodeInspector
		{answer}
		node={more.node}
		rows={more.drawn.software}
		{all}
		centre={digest ? centre?.software.id : undefined}
		claims={more.drawn.claims}
		partly={more.drawn.issues.next
			? { read: more.drawn.issues.read, total: answer.counts.findings }
			: undefined}
		chosen={more.selectedId}
		{reviewer}
	/>
{:else if !more.pending}
	<AnswerInspector {answer} {row} {finding} {reviewer} {now} />
{/if}
{#if centre}
	<!-- What the map has beside the rows of the table. -->
	{#if centre.places.length > 0}
		<RunningPlaces
			places={digest ? centre.places : [{ ...centre.places[0], copies: answer.counts.copies ?? 0 }]}
			copies={near.copies?.copies}
		/>
	{/if}
	{#if digest}
		<PackagesInside {answer} row={centre} without={near.packages?.page.total} />
	{/if}
	{#if near.failure}
		<InlineError message={near.failure.message} onRetry={near.failure.retry} />
	{/if}
{/if}
