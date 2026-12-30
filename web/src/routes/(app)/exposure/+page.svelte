<!-- Exposure (FR17, UX-DR23, UX-DR40): one question from the URL and its answer in words, then the list with the map (Graph) or a table, and the inspector; a fingerprint shows what is in its software and where it runs. ⌘K changes the question. -->
<script lang="ts">
	import { createQuery, useQueryClient } from '@tanstack/svelte-query';
	import { onDestroy, untrack, type Snippet } from 'svelte';
	import { permits, registerActions } from '$lib/command/registry';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import { getAnnouncer } from '$lib/design/announcer';
	import InlineError from '$lib/design/InlineError.svelte';
	import Pager from '$lib/design/Pager.svelte';
	import Surface from '$lib/design/Surface.svelte';
	import { errorMessage } from '$lib/envelope';
	import { answeredAt, shown, spokenWords } from '$lib/exposure/answer';
	import { askAgain, PAGE_SIZE, questionQuery } from '$lib/exposure/ask';
	import { formIn, stepWords } from '$lib/exposure/centre';
	import { mapState } from '$lib/exposure/map-state.svelte';
	import { canTakeFocus, link, moves } from '$lib/exposure/moves.svelte';
	import { nearby } from '$lib/exposure/near.svelte';
	import { digestIn, type ExposureState } from '$lib/exposure/question';
	import { answerRows, type Kept } from '$lib/exposure/selection.svelte';
	import { tableRows } from '$lib/exposure/table-rows.svelte';
	import { questionWords, subject } from '$lib/exposure/question-words';
	import { shell } from '$lib/messages/catalogue';
	import { exposure } from '$lib/messages/exposure';
	import { title } from '$lib/software/software';
	import AnswerInspector from './AnswerInspector.svelte';
	import AnswerLine from './AnswerLine.svelte';
	import Caveats from './Caveats.svelte';
	import ExportAnswer from './ExportAnswer.svelte';
	import ExposureHeader from './ExposureHeader.svelte';
	import FindingColumn from './FindingColumn.svelte';
	import MapReading from './MapReading.svelte';
	import MapTrail from './MapTrail.svelte';
	import PackagesInside from './PackagesInside.svelte';
	import NoAnswer from './NoAnswer.svelte';
	import RunningPlaces from './RunningPlaces.svelte';
	import SoftwareColumn from './SoftwareColumn.svelte';
	import TableReading from './TableReading.svelte';
	import UncheckedRow from './UncheckedRow.svelte';

	let { data } = $props();

	const queryClient = useQueryClient();
	const reviewer = $derived(permits(data.user?.role, 'analyst'));
	const table = $derived(data.view === 'table');

	const question = createQuery(() => questionQuery(queryClient, data.q));
	const view = $derived(shown(data.q, question, question.errorUpdatedAt || Date.now()));
	const answer = $derived('answer' in view ? view.answer : undefined);
	const complete = $derived(view.kind === 'answer');
	const digest = $derived(answer?.query.kind === 'digest');
	const now = $derived(answer ? Date.parse(answeredAt(answer)) : 0);

	const rows = answerRows(() => ({ url: data, answer, complete }));
	const route = moves(() => ({ url: data }));
	const centre = $derived(answer?.software.items[0]);
	const hasRows = $derived(
		digest ? centre !== undefined : (answer?.software.items.length ?? 0) > 0
	);
	/** A question that runs, a zero and a fingerprint that no software has get no map. */
	const mapped = $derived(!table && complete && hasRows);
	/** The map has a centre of its own, so no row of the list is selected before the reader chooses one. */
	const centred = $derived(mapped && !digest && formIn(data.q) !== undefined);
	const drawn = $derived(mapped ? answer : undefined);
	const near = nearby(() => (complete && hasRows ? answer : undefined));
	const map = mapState(() =>
		drawn
			? {
					waiting: rows.reading || near.reading,
					answer: drawn,
					row,
					finding,
					node: rows.node,
					step: rows.step,
					near,
					now
				}
			: undefined
	);
	const more = tableRows(() => ({
		url: data,
		answer,
		complete,
		software: rows.software,
		node: rows.node,
		reading: rows.reading,
		near,
		rowsOf: map.rowsOf,
		now
	}));
	/** The first row stands in only while nothing else is selected. */
	const elsewhere = $derived(more.apart || more.pending);
	const row = $derived(
		elsewhere ? undefined : (rows.row ?? (centred ? undefined : rows.software[0]))
	);
	const finding = $derived(
		elsewhere ? undefined : (rows.finding ?? (table ? rows.findings[0] : undefined))
	);
	const node = $derived(map.drawing?.named ? map.drawing.node : more.node);

	const selectedId = $derived(digest ? finding?.issue.id : row?.software.id);
	// A link can name a row that the answer does not have: then the first one shows, and nothing is open.
	const opened = $derived((digest ? rows.finding : rows.row) !== undefined || node !== undefined);
	const current = $derived.by(() => {
		if (!opened) return undefined;
		if (node) return node.version ? `${node.name} ${node.version}` : node.name;
		if (digest) return finding && `${finding.issue.package.name} ${finding.issue.package.version}`;
		return row && title(row.software);
	});
	const asked = $derived(data.q ? questionWords(data.q, answer) : exposure.purpose);

	const announcer = getAnnouncer();
	const spoken = $derived(spokenWords(view));
	$effect(() => {
		// The region of the shell is there before the words, so that they are read out.
		if (spoken) announcer?.announce(spoken);
	});

	const selecting = (id: string): Partial<ExposureState> => ({
		...(digest ? { issue: id } : { software: id, issue: undefined }),
		node: undefined
	});
	const href = (change: Partial<ExposureState>) => link({ ...data, ...change });
	const select = (id: string) => href(selecting(id));
	const unpinned = { software: undefined, issue: undefined, node: undefined };

	/** Selects a node of the map; its row can be of a page that the list does not show. */
	function choose(change: Partial<ExposureState>, of: Kept) {
		const id = of.row?.software.id ?? of.finding?.issue.id;
		if (id) rows.keep(id, of);
		// Only the Table says which finding of a vulnerability it is.
		return route.go(digest ? change : { issue: undefined, ...change });
	}

	/** The rows of the page, as `J` and `K` go through them. */
	function step(by: 1 | -1) {
		if (more.pending) return;
		const first = digest
			? rows.findings.map(({ issue }) => issue.id)
			: rows.software.map((one) => one.software.id);
		const all = [...first.map((id) => ({ id, to: selecting(id) })), ...more.stops];
		const at = all.findIndex(({ id }) => id === (more.selectedId ?? selectedId));
		// A selected finding of another page of them: on from the start of the page that shows.
		const away = at < 0 && more.selectedId !== undefined;
		const next = away ? all[first.length + Math.min(by, 0)] : all[at + by];
		if (next) void route.go(next.to);
	}
	onDestroy(
		registerActions([
			{ id: 'list.next', label: exposure.next, group: 'actions', run: () => step(1) },
			{ id: 'list.previous', label: exposure.previous, group: 'actions', run: () => step(-1) }
		])
	);

	const trail = $derived(route.steps);
	const only = $derived(trail.length > 0 ? link({ q: data.q, view: data.view }) : undefined);
	const asking = $derived.by(() => {
		if (formIn(data.q)?.kind === 'place') return exposure.askingThere;
		return digestIn(data.q) === undefined ? exposure.asking : exposure.askingInside;
	});

	let slot = $state<HTMLElement>();
	// A move without a map gives the focus to the answer, so that it is not lost with the node.
	$effect(() => {
		if (!route.arrived || mapped || view.kind === 'asking' || view.kind === 'running') return;
		route.landed();
		if (canTakeFocus()) slot?.focus({ preventScroll: true });
	});
	// A newer answer to the same question draws its map again, which would lose the focus.
	$effect.pre(() => {
		void answer?.id;
		const here = typeof document === 'undefined' ? null : document.activeElement;
		if (untrack(() => mapped) && here?.closest('[data-map-node]')) untrack(route.again);
	});
	function again() {
		// Its button goes away while the question is asked, so the focus moves to what stays.
		slot?.focus();
		void askAgain(queryClient, data.q);
	}
</script>

{#snippet gap()}
	<UncheckedRow answer={complete && !digest ? answer : undefined} map={mapped} />
{/snippet}

{#snippet pager()}
	{#if rows.failure}
		<InlineError message={errorMessage(rows.failure.error)} onRetry={rows.failure.retry} />
	{:else if complete && rows.paged}
		{@const { page: list, items } = digest ? rows.paged.findings : rows.paged.software}
		<Pager
			total={list.total}
			shown={items.length}
			pageSize={PAGE_SIZE}
			next={list.next_cursor}
			bind:cursor={() => rows.pages.cursor, (cursor) => rows.turn({ cursor })}
			bind:visited={() => rows.pages.visited, (visited) => rows.turn({ visited })}
		/>
	{/if}
{/snippet}

{#snippet column()}
	{#if answer}
		{#if digest}
			<FindingColumn {answer} rows={rows.findings} {selectedId} {complete} href={select} />
			{@render pager()}
			{#if centre && centre.places.length > 0}<RunningPlaces places={centre.places} />{/if}
			{#if centre}
				<PackagesInside {answer} row={centre} without={near.packages?.page.total} />
			{/if}
		{:else}
			<SoftwareColumn {answer} rows={rows.software} {selectedId} {complete} {now} href={select} />
			{@render pager()}
			{@render gap()}
		{/if}
	{:else}
		<div class="flex flex-col gap-3 px-list-gutter py-6" aria-busy="true">
			<Skeleton class="h-12 w-full" />
			<Skeleton class="h-12 w-full" />
		</div>
	{/if}
{/snippet}

<Surface
	title={shell.exposure}
	summary={asked}
	open={opened}
	{current}
	stacked
	list={!table && (hasRows || view.kind === 'asking') ? column : undefined}
>
	{#snippet header(heading: Snippet)}
		<ExposureHeader
			{heading}
			subject={data.q ? subject(data.q, answer) : undefined}
			view={data.view}
			read={hasRows ? (view) => void route.go({ view }) : undefined}
		>
			<div bind:this={slot} tabindex="-1">
				{#if 'answer' in view}
					<AnswerLine answer={view.answer} kind={view.kind} />
				{:else}
					<NoAnswer state={view} {asking} {again} />
				{/if}
			</div>
			<ExportAnswer
				q={data.q}
				answer={complete ? answer : undefined}
				order={digest ? undefined : rows.order}
			/>
		</ExposureHeader>
	{/snippet}
	{#if trail.length > 0}
		<MapTrail
			steps={trail}
			current={stepWords(data.q, answer)}
			username={data.user?.username}
			moves={mapped}
		/>
	{/if}
	{#if answer}
		{#if table && hasRows}
			<TableReading
				{answer}
				{rows}
				{more}
				{row}
				{finding}
				{near}
				{complete}
				label={asked}
				{reviewer}
				{now}
				{select}
				{href}
				{pager}
			/>
		{:else if map.drawing}
			<MapReading
				{answer}
				drawing={map.drawing}
				keep={map.keep}
				{row}
				{finding}
				{reviewer}
				{now}
				select={choose}
				move={route.move}
				unpin={() => route.go(unpinned)}
				{again}
				{only}
				arrived={route.arrived}
				landed={route.landed}
				nearFailure={near.failure}
			/>
		{:else if mapped}
			<div class="flex flex-col gap-3 border-b border-rule p-7" aria-busy="true">
				<Skeleton class="h-80 w-full" />
			</div>
		{:else}
			<AnswerInspector {answer} {row} {finding} {reviewer} {now} />
		{/if}
		{#if answer.unmatched_places.length > 0}
			<RunningPlaces places={answer.unmatched_places} />
		{/if}
		{#if !hasRows}{@render gap()}{/if}
		<Caveats {answer} map={mapped} />
	{/if}
</Surface>
