<!-- Exposure (FR17, UX-DR23, UX-DR40): one question from the URL and its answer in words, then the list with the map (Graph) or a table, and the inspector; a fingerprint shows what is in its software and where it runs. ⌘K changes the question. -->
<script lang="ts">
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { createQuery, useQueryClient } from '@tanstack/svelte-query';
	import { onDestroy, untrack, type Snippet } from 'svelte';
	import { permits, registerActions } from '$lib/command/registry';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import { getAnnouncer } from '$lib/design/announcer';
	import GapRow from '$lib/design/GapRow.svelte';
	import InlineError from '$lib/design/InlineError.svelte';
	import Pager from '$lib/design/Pager.svelte';
	import Surface from '$lib/design/Surface.svelte';
	import { errorMessage } from '$lib/envelope';
	import {
		answeredAt,
		questionWords,
		shown,
		spokenWords,
		subject,
		unchecked,
		type SoftwareRow
	} from '$lib/exposure/answer';
	import {
		answerPageQuery,
		askAgain,
		isBadCursor,
		isGone,
		PAGE_SIZE,
		questionQuery,
		type Order
	} from '$lib/exposure/ask';
	import { findingRows, type FindingRow } from '$lib/exposure/fingerprint';
	import { mapState } from '$lib/exposure/map-state.svelte';
	import { digestIn, stateQuery, type ExposureState } from '$lib/exposure/question';
	import { shell } from '$lib/messages/catalogue';
	import { exposure } from '$lib/messages/exposure';
	import { home } from '$lib/messages/home';
	import { title } from '$lib/software/software';
	import AnswerInspector from './AnswerInspector.svelte';
	import AnswerLine from './AnswerLine.svelte';
	import Caveats from './Caveats.svelte';
	import ExposureHeader from './ExposureHeader.svelte';
	import FindingColumn from './FindingColumn.svelte';
	import MapReading from './MapReading.svelte';
	import NoAnswer from './NoAnswer.svelte';
	import RunningPlaces from './RunningPlaces.svelte';
	import SoftwareColumn from './SoftwareColumn.svelte';
	import TableReading from './TableReading.svelte';

	let { data } = $props();

	const queryClient = useQueryClient();
	const reviewer = $derived(permits(data.user?.role, 'analyst'));
	const table = $derived(data.view === 'table');

	const question = createQuery(() => questionQuery(queryClient, data.q));
	const view = $derived(shown(data.q, question, question.errorUpdatedAt || Date.now()));
	const answer = $derived('answer' in view ? view.answer : undefined);
	const complete = $derived(view.kind === 'answer');
	const digest = $derived(answer?.query.kind === 'digest');

	// The order belongs to the question; the page to one order of one answer.
	let sorted = $state.raw<{ q: string; order: Order }>();
	const order = $derived(table && sorted?.q === data.q ? sorted.order : undefined);
	const listKey = $derived(`${answer?.id} ${order?.by} ${order?.descending}`);
	type Trail = { of: string; cursor?: string; visited: (string | undefined)[] };
	let pages = $state.raw<Trail>({ of: '', visited: [] });
	const trail = $derived<Trail>(pages.of === listKey ? pages : { of: listKey, visited: [] });

	const page = createQuery(() =>
		answerPageQuery(complete ? answer?.id : undefined, {
			order: digest ? undefined : order,
			[digest ? 'findings' : 'software']: trail.cursor
		})
	);
	const onFirst = $derived(!trail.cursor && (digest || !order));
	const pageFailed = $derived(
		!onFirst && page.isError && !isGone(page.error) && !isBadCursor(page.error)
	);
	// The rows of the first page never stand under the position or the order of one that failed.
	const paged = $derived(onFirst ? answer : (page.data ?? (pageFailed ? undefined : answer)));
	$effect(() => {
		if (onFirst || !page.error) return;
		if (isGone(page.error)) void askAgain(queryClient, data.q);
		else if (isBadCursor(page.error) && trail.cursor) pages = { of: listKey, visited: [] };
	});

	// What was selected stays known, by its ID: it can be on another page than this one.
	type Kept = { row?: SoftwareRow; finding?: FindingRow };
	let kept = $state.raw<{ of?: string; rows: Record<string, Kept> }>({ rows: {} });
	const keptOf = (id: string | undefined) =>
		id !== undefined && kept.of === answer?.id ? kept.rows[id] : undefined;
	function keep(id: string, one: Kept) {
		const before = untrack(() => (kept.of === answer?.id ? kept.rows : {}));
		if (answer) kept = { of: answer.id, rows: { ...before, [id]: one } };
	}
	const software = $derived(paged?.software.items ?? []);
	const named = $derived(software.find((row) => row.software.id === data.software));
	$effect(() => {
		if (named) keep(named.software.id, { row: named });
	});
	const row = $derived(named ?? keptOf(data.software)?.row ?? software[0]);
	const centre = $derived(answer?.software.items[0]);
	const findings = $derived(digest && paged ? findingRows(paged, centre) : []);
	const issueNamed = $derived(findings.find(({ issue }) => issue.id === data.issue));
	$effect(() => {
		if (issueNamed) keep(issueNamed.issue.id, { finding: issueNamed });
	});
	const finding = $derived(
		issueNamed ?? keptOf(data.issue)?.finding ?? (table ? findings[0] : undefined)
	);

	const hasRows = $derived(
		digest ? centre !== undefined : (answer?.software.items.length ?? 0) > 0
	);
	/** A question that runs, a zero and a fingerprint that no software has get no map. */
	const mapped = $derived(!table && complete && hasRows);
	const map = mapState(() =>
		mapped && answer ? { answer, row, finding, named: data.node, now } : undefined
	);
	const node = $derived(map.drawing?.node);

	const selectedId = $derived(digest ? finding?.issue.id : row?.software.id);
	// A link can name a row that is not on this page: then the first one shows, and nothing is open.
	const opened = $derived(
		(selectedId !== undefined && selectedId === (digest ? data.issue : data.software)) ||
			node !== undefined
	);
	const current = $derived.by(() => {
		if (!opened) return undefined;
		if (node) return node.version ? `${node.name} ${node.version}` : node.name;
		if (digest) return finding && `${finding.issue.package.name} ${finding.issue.package.version}`;
		return row && title(row.software);
	});
	const now = $derived(answer ? Date.parse(answeredAt(answer)) : 0);
	const asked = $derived(data.q ? questionWords(data.q, answer) : exposure.purpose);
	const waiting = $derived(answer ? unchecked(answer) : 0);

	const announcer = getAnnouncer();
	const spoken = $derived(spokenWords(view));
	$effect(() => {
		// The region of the shell is there before the words, so that they are read out.
		if (spoken) announcer?.announce(spoken);
	});

	const link = (to: ExposureState) => `${resolve('/exposure')}${stateQuery(to)}`;
	const selecting = (id: string): Partial<ExposureState> => ({
		...(digest ? { issue: id } : { software: id }),
		node: undefined
	});
	const select = (id: string) => link({ ...data, ...selecting(id) });
	/** Where a navigation goes that has not arrived: the next change keeps what it chose. */
	let ahead: ExposureState | undefined;
	async function go(change: Partial<ExposureState>) {
		const next = { ...(ahead ?? data), ...change };
		ahead = next;
		// eslint-disable-next-line svelte/no-navigation-without-resolve -- `link` resolves the path
		await goto(link(next), { noScroll: true, keepFocus: true, replaceState: true });
		if (ahead === next) ahead = undefined;
	}

	/** Selects a node of the map; its row can be of a page that the list does not show. */
	function choose(change: Partial<ExposureState>, of: Kept) {
		const id = of.row?.software.id ?? of.finding?.issue.id;
		if (id) keep(id, of);
		return go(change);
	}

	/** The rows of the page, as `J` and `K` go through them. */
	function step(by: 1 | -1) {
		const ids = digest ? findings.map(({ issue }) => issue.id) : software.map((r) => r.software.id);
		const at = selectedId === undefined ? -1 : ids.indexOf(selectedId);
		const id = ids[at + by];
		if (id) void go(selecting(id));
	}
	onDestroy(
		registerActions([
			{ id: 'list.next', label: exposure.next, group: 'actions', run: () => step(1) },
			{ id: 'list.previous', label: exposure.previous, group: 'actions', run: () => step(-1) }
		])
	);

	let slot = $state<HTMLElement>();
	function again() {
		// Its button goes away while the question is asked, so the focus moves to what stays.
		slot?.focus();
		void askAgain(queryClient, data.q);
	}
</script>

{#snippet gap()}
	{#if waiting > 0 && complete && !digest}
		<GapRow
			count={waiting}
			sentence={exposure.gap(mapped)}
			href={resolve('/software')}
			linkLabel={home.seeInSoftware}
		/>
	{/if}
{/snippet}

{#snippet pager()}
	{#if pageFailed}
		<InlineError
			message={errorMessage(page.error)}
			onRetry={() => page.refetch({ cancelRefetch: false })}
		/>
	{:else if complete && paged}
		{@const { page: list, items } = digest ? paged.findings : paged.software}
		<Pager
			total={list.total}
			shown={items.length}
			pageSize={PAGE_SIZE}
			next={list.next_cursor}
			bind:cursor={() => trail.cursor, (cursor) => (pages = { ...trail, cursor })}
			bind:visited={() => trail.visited, (visited) => (pages = { ...trail, visited })}
		/>
	{/if}
{/snippet}

{#snippet column()}
	{#if answer}
		{#if digest}
			<FindingColumn {answer} rows={findings} {selectedId} {complete} href={select} />
			{@render pager()}
			{#if centre && centre.places.length > 0}<RunningPlaces places={centre.places} />{/if}
		{:else}
			<SoftwareColumn {answer} rows={software} {selectedId} {complete} {now} href={select} />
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
			read={hasRows ? (view) => void go({ view }) : undefined}
		>
			<div bind:this={slot} tabindex="-1">
				{#if 'answer' in view}
					<AnswerLine answer={view.answer} kind={view.kind} />
				{:else}
					<NoAnswer state={view} inside={digestIn(data.q) !== undefined} {again} />
				{/if}
			</div>
		</ExposureHeader>
	{/snippet}
	{#if answer}
		{#if table && hasRows}
			<TableReading
				{answer}
				{software}
				{findings}
				{selectedId}
				{complete}
				{order}
				sort={(next) => (sorted = { q: data.q, order: next })}
				busy={!onFirst && page.isFetching}
				label={asked}
				{now}
				href={select}
				{pager}
			/>
		{/if}
		{#if map.drawing}
			<MapReading
				{answer}
				drawing={map.drawing}
				keep={map.keep}
				{row}
				{finding}
				{reviewer}
				{now}
				select={choose}
				{again}
			/>
		{:else}
			<AnswerInspector {answer} {row} {finding} {reviewer} {now} />
		{/if}
		{#if table && digest && centre && centre.places.length > 0}
			<RunningPlaces places={centre.places} />
		{/if}
		{#if answer.unmatched_places.length > 0}
			<RunningPlaces places={answer.unmatched_places} />
		{/if}
		{#if !hasRows}{@render gap()}{/if}
		<Caveats {answer} map={mapped} />
	{/if}
</Surface>
