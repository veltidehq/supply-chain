<!-- Exposure (FR17, UX-DR23, UX-DR40): one question from the URL and its answer in words, then its software as a list or a table with the inspector; a fingerprint shows what is in its software and where it runs. ⌘K changes the question. -->
<script lang="ts">
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { createQuery, useQueryClient } from '@tanstack/svelte-query';
	import { onDestroy, type Snippet } from 'svelte';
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
	import { digestIn, stateQuery, type ExposureState } from '$lib/exposure/question';
	import { shell } from '$lib/messages/catalogue';
	import { exposure } from '$lib/messages/exposure';
	import { home } from '$lib/messages/home';
	import { title } from '$lib/software/software';
	import AnswerLine from './AnswerLine.svelte';
	import Caveats from './Caveats.svelte';
	import ExposureHeader from './ExposureHeader.svelte';
	import FindingColumn from './FindingColumn.svelte';
	import FindingInspector from './FindingInspector.svelte';
	import FindingTable from './FindingTable.svelte';
	import NoAnswer from './NoAnswer.svelte';
	import RunningPlaces from './RunningPlaces.svelte';
	import SoftwareColumn from './SoftwareColumn.svelte';
	import SoftwareInspector from './SoftwareInspector.svelte';
	import SoftwareTable from './SoftwareTable.svelte';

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

	// A selected piece of software that is not on this page stays in the inspector.
	let kept = $state.raw<{ of: string; row: SoftwareRow }>();
	const software = $derived(paged?.software.items ?? []);
	const named = $derived(software.find((row) => row.software.id === data.software));
	$effect(() => {
		if (named && answer) kept = { of: answer.id, row: named };
	});
	const row = $derived(
		named ??
			(kept && kept.of === answer?.id && kept.row.software.id === data.software
				? kept.row
				: software[0])
	);
	const centre = $derived(answer?.software.items[0]);
	const findings = $derived(digest && paged ? findingRows(paged, centre) : []);
	const issueNamed = $derived(findings.find(({ issue }) => issue.id === data.issue));
	let keptFinding = $state.raw<{ of: string; row: FindingRow }>();
	$effect(() => {
		if (issueNamed && answer) keptFinding = { of: answer.id, row: issueNamed };
	});
	const finding = $derived(
		issueNamed ??
			(keptFinding && keptFinding.of === answer?.id && keptFinding.row.issue.id === data.issue
				? keptFinding.row
				: findings[0])
	);

	const selectedId = $derived(digest ? finding?.issue.id : row?.software.id);
	// A link can name a row that is not on this page: then the first one shows, and nothing is open.
	const opened = $derived(
		selectedId !== undefined && selectedId === (digest ? data.issue : data.software)
	);
	const current = $derived.by(() => {
		if (!opened) return undefined;
		if (digest) return finding && `${finding.issue.package.name} ${finding.issue.package.version}`;
		return row && title(row.software);
	});
	const now = $derived(answer ? Date.parse(answeredAt(answer)) : 0);
	const asked = $derived(data.q ? questionWords(data.q, answer) : exposure.purpose);
	const waiting = $derived(answer ? unchecked(answer) : 0);
	const hasRows = $derived(
		digest ? centre !== undefined : (answer?.software.items.length ?? 0) > 0
	);

	const announcer = getAnnouncer();
	const spoken = $derived(spokenWords(view));
	$effect(() => {
		// The region of the shell is there before the words, so that they are read out.
		if (spoken) announcer?.announce(spoken);
	});

	const to = (change: Partial<ExposureState>) =>
		`${resolve('/exposure')}${stateQuery({
			q: data.q,
			view: data.view,
			software: data.software,
			issue: data.issue,
			...change
		})}`;
	const select = (id: string) => to(digest ? { issue: id } : { software: id });
	// eslint-disable-next-line svelte/no-navigation-without-resolve -- `to` resolves the path
	const go = (href: string) => goto(href, { noScroll: true, keepFocus: true, replaceState: true });

	/** The rows of the page, as `J` and `K` go through them. */
	function step(by: 1 | -1) {
		const ids = digest ? findings.map(({ issue }) => issue.id) : software.map((r) => r.software.id);
		const at = selectedId === undefined ? -1 : ids.indexOf(selectedId);
		const id = ids[at + by];
		if (id) void go(select(id));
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
			sentence={exposure.gap}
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
			read={hasRows ? (view) => void go(to({ view })) : undefined}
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
			{#if digest}
				<FindingTable
					{answer}
					rows={findings}
					{selectedId}
					{complete}
					label={asked}
					href={select}
				/>
				{@render pager()}
			{:else}
				<SoftwareTable
					{answer}
					rows={software}
					{selectedId}
					{order}
					sort={complete ? (next) => (sorted = { q: data.q, order: next }) : undefined}
					busy={!onFirst && page.isFetching}
					label={asked}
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
		{/if}
		{#if digest && finding && centre}
			<FindingInspector row={finding} software={centre.software.id} {reviewer} />
		{:else if digest && centre}
			<div class="border-b border-rule px-detail-cell-x py-detail-cell-y">
				<!-- eslint-disable svelte/no-navigation-without-resolve -- the path is resolve('/software') with the software -->
				<a
					href="{resolve('/software')}?software={encodeURIComponent(centre.software.id)}"
					class="inline-flex min-h-button-height items-center rounded-sm bg-primary px-4 font-medium text-primary-foreground hover:bg-lime-hover"
					data-open-software
				>
					<!-- eslint-enable svelte/no-navigation-without-resolve -->
					{exposure.openSoftware}
				</a>
			</div>
		{:else if !digest && row}
			<SoftwareInspector {answer} {row} {reviewer} {now} />
		{/if}
		{#if table && digest && centre && centre.places.length > 0}
			<RunningPlaces places={centre.places} />
		{/if}
		{#if answer.unmatched_places.length > 0}
			<RunningPlaces places={answer.unmatched_places} />
		{/if}
		{#if !hasRows}{@render gap()}{/if}
		<Caveats {answer} />
	{/if}
</Surface>
