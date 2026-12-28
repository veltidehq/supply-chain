<!-- The selected issue (FR12, UX-DR9): Overview and Exposure on Home; Review, Exposure and History on Findings (Stories 5.4, 5.5 and 6.3). The tab bar and what its end holds, the title, the record's first sentence with its source, severity, the Actively exploited pill with its KEV tag, the facts, what vendors say (Story 5.7, Review only), what the page adds (a Review link, the review panel) and the technical details, which also ask why the issue has its place in the order (Story 5.1). -->
<script module lang="ts">
	export type IssueTab = 'first' | 'exposure' | 'history';
</script>

<script lang="ts">
	import Activity from '@lucide/svelte/icons/activity';
	import Scale from '@lucide/svelte/icons/scale';
	import { resolve } from '$app/paths';
	import { createQuery } from '@tanstack/svelte-query';
	import { tick, type Snippet } from 'svelte';
	import SeverityMarker from '$lib/design/SeverityMarker.svelte';
	import StatusChip from '$lib/design/StatusChip.svelte';
	import TechnicalDetails from '$lib/design/TechnicalDetails.svelte';
	import { ageWords, number, pieces } from '$lib/messages/home';
	import { GROUP_WORDS, issueList, issues, SOURCE_TERMS, SOURCE_WORDS } from '$lib/messages/issues';
	import { reviewFacts, reviewScope } from '$lib/messages/review';
	import { history as historyWords } from '$lib/messages/trail';
	import type { EnrichmentLoaded } from '$lib/posture/posture';
	import ExposureSummary from '$lib/exposure/ExposureSummary.svelte';
	import IssueHistory from './IssueHistory.svelte';
	import { findingKey, fixWords, loadFinding, settled, type FindingGroup } from './issues';
	import OwnDecisions from './OwnDecisions.svelte';
	import { exposureQuery, whatToDo } from './review';
	import VendorClaims from './VendorClaims.svelte';

	let {
		issue,
		loaded,
		tab = 'overview',
		shown = $bindable('first'),
		end,
		children
	}: {
		issue: FindingGroup;
		loaded: EnrichmentLoaded;
		/** The first tab and its facts: Overview on Home, Review on Findings, where History ends the tabs. */
		tab?: 'overview' | 'review';
		/** The open tab; the answers of the first one stay while another shows. */
		shown?: IssueTab;
		/** The end of the tab bar: the position and its keys on Findings. */
		end?: Snippet;
		/** Between the facts and the technical details; absent for an auditor. */
		children?: Snippet;
	} = $props();

	// ponytail: no poll, as each read ranks the whole fleet (DW-109); a new selection, a changed row or
	// window focus asks again after 10 s, so between them the position can be behind the list.
	const finding = createQuery(() => ({
		queryKey: findingKey(issue),
		queryFn: ({ signal }) => loadFinding(settled(signal), issue.id),
		// A deep link to an issue off the page has just read the same answer.
		staleTime: 10_000
	}));
	const title = $derived(`${issue.package.name} ${issue.package.version}`);
	// As in the Software detail, the age counts from when the answer was read.
	const checked = $derived(
		finding.data?.checked_at
			? ageWords(Math.max(0, (finding.dataUpdatedAt - Date.parse(finding.data.checked_at)) / 1_000))
			: undefined
	);

	const tabs = $derived([
		{
			id: 'issue-tab',
			panel: 'issue-panel',
			label: tab === 'review' ? issueList.review : issues.overview,
			shows: 'first'
		},
		{
			id: 'issue-exposure-tab',
			panel: 'issue-exposure',
			label: reviewFacts.exposure,
			count: issue.places,
			shows: 'exposure'
		},
		...(tab === 'review'
			? [
					{
						id: 'issue-history-tab',
						panel: 'issue-history',
						label: historyWords.tab,
						shows: 'history'
					}
				]
			: [])
	] as { id: string; panel: string; label: string; count?: number; shows: IssueTab }[]);
	let bar = $state<HTMLElement>();
	/** The keys of a tab list: the arrows go round, Home and End go to the ends; the focus follows. */
	async function move(event: KeyboardEvent) {
		// Alt and an arrow, or Command and one, are Back and Forward of the browser.
		if (event.altKey || event.ctrlKey || event.metaKey) return;
		const at = tabs.findIndex((item) => item.shows === shown);
		const to = { ArrowRight: at + 1, ArrowLeft: at - 1, Home: 0, End: -1 }[event.key];
		if (to === undefined) return;
		event.preventDefault();
		shown = tabs.at(to % tabs.length)?.shows ?? 'first';
		await tick();
		bar?.querySelector<HTMLElement>('[aria-selected="true"]')?.focus();
	}
</script>

<!-- NOTE: How to fix and Details wait for UX (EXPERIENCE Open item 14). -->
<section aria-label={title} data-issue-overview>
	<!-- On a narrow screen the end wraps under the tabs. -->
	<div class="flex flex-wrap border-b border-rule">
		<div
			bind:this={bar}
			role="tablist"
			aria-label={issues.tabs}
			class="flex min-h-tab-height flex-wrap"
		>
			{#each tabs as item (item.id)}
				{@const current = item.shows === shown}
				<button
					type="button"
					role="tab"
					id={item.id}
					aria-selected={current}
					aria-controls={item.panel}
					tabindex={current ? 0 : -1}
					class={[
						'min-h-tab-height px-6.5 text-15 font-semibold -outline-offset-2',
						current
							? 'bg-forest text-on-forest focus-visible:outline-lime dark:inset-ring dark:inset-ring-forest-2'
							: 'text-text-2 hover:bg-row-hover'
					]}
					onclick={() => (shown = item.shows)}
					onkeydown={move}
				>
					{item.label}
					{#if item.count !== undefined}
						<span class={['font-normal', current ? 'text-sage' : 'text-text-3']}>
							{number(item.count)}
						</span>
					{/if}
				</button>
			{/each}
		</div>
		{@render end?.()}
	</div>
	<!-- Focused after Save and next, so `J` and `K` work on (Story 5.4). -->
	<h2 tabindex="-1" class="mx-detail-cell-x mt-detail-cell-y text-24 font-semibold text-text">
		{issue.package.name} <span class="font-normal text-text-3">{issue.package.version}</span>
	</h2>
	{#if shown === 'exposure'}
		<div
			role="tabpanel"
			id="issue-exposure"
			aria-labelledby="issue-exposure-tab"
			class="px-detail-cell-x pt-4 pb-detail-cell-y"
		>
			{#key issue.id}<ExposureSummary {issue} first={10} />{/key}
		</div>
	{:else if shown === 'history'}
		<div role="tabpanel" id="issue-history" aria-labelledby="issue-history-tab">
			<IssueHistory id={issue.id} />
		</div>
	{/if}
	<!-- Hidden, not removed: the answers that are not saved stay while the reader looks at another tab. -->
	<div
		role="tabpanel"
		id="issue-panel"
		aria-labelledby="issue-tab"
		hidden={shown !== 'first'}
		class="flex flex-col gap-4 px-detail-cell-x pt-4 pb-detail-cell-y"
	>
		{#if issue.sentence}
			<div class="flex max-w-[58ch] flex-col gap-1" data-sentence>
				<p class="text-15 text-text-2">{issue.sentence.text}</p>
				<p class="text-12 text-text-3">
					{SOURCE_WORDS[issue.sentence.source]} · {SOURCE_TERMS[issue.sentence.source]} · {issues.retrieved(
						issue.sentence.retrieved_at
					)}
				</p>
			</div>
		{/if}
		<div class="flex flex-wrap items-center gap-3 text-14">
			{#if issue.group === 'licence'}
				<span class="inline-flex items-center gap-1.5 text-text-2">
					<Scale class="size-4" aria-hidden="true" />{GROUP_WORDS.licence}
				</span>
			{:else}
				<SeverityMarker level={issue.group} />
			{/if}
			{#if issue.kev}
				<span
					class="inline-flex items-center gap-1.5 rounded-pill bg-clay-wash px-2.5 py-0.5 font-medium text-clay"
				>
					<Activity class="size-3.5" aria-hidden="true" />{issues.exploited}
				</span>
				<span
					class="rounded-xs bg-chip px-1.5 py-0.5 font-mono text-12 leading-none text-text-2"
					data-kev-tag
				>
					{issues.kevTag}
				</span>
			{/if}
		</div>
		<dl
			class="grid grid-cols-1 gap-x-4 gap-y-3 text-15 break-words sm:grid-cols-[8rem_minmax(0,1fr)]"
		>
			<dt class="text-text-2">{issues.vulnerability}</dt>
			<dd class="font-mono text-14 text-text">{issue.vulnerability_id}</dd>
			{#if tab === 'review'}
				<dt class="text-text-2">{reviewFacts.exposure}</dt>
				<dd class="flex flex-wrap gap-x-3 text-text">
					{reviewFacts.places(issue.places)}
					<!-- eslint-disable svelte/no-navigation-without-resolve -- the path is resolve('/exposure') with its query -->
					<a
						href="{resolve('/exposure')}{exposureQuery(issue)}"
						class="font-medium text-forest-ink underline underline-offset-2"
					>
						<!-- eslint-enable svelte/no-navigation-without-resolve -->
						{reviewFacts.seeMap}
					</a>
				</dd>
				<dt class="text-text-2">{reviewFacts.whatToDo}</dt>
				<dd class="text-text">{whatToDo(issue)}</dd>
			{:else}
				<dt class="text-text-2">{issues.foundIn}</dt>
				<dd class="text-text">{pieces(issue.places)}</dd>
				<dt class="text-text-2">{issues.theFix}</dt>
				<dd class="text-text">{fixWords(issue.fix)}</dd>
			{/if}
			<dt class="text-text-2">{issues.reviewStatus}</dt>
			<dd class="flex flex-col items-start gap-1.5" data-review-status>
				<StatusChip status={issue.triage_status} mixed={issue.mixed} places={issue.places} />
				{#if tab === 'review'}
					<!-- The finding-wide status is the chip itself while no place differs. -->
					{#if issue.decision || issue.mixed > 0}
						<p class="flex flex-wrap items-center gap-x-3 gap-y-1 text-14 text-text">
							<span class="font-semibold">{reviewScope.all}</span>
							{#if issue.mixed > 0}
								<StatusChip status={issue.triage_status} />
							{/if}
						</p>
					{/if}
					{#if issue.decision}
						<p class="text-14 text-text-2">
							{reviewFacts.decided(issue.decision.author, issue.decision.decided_at)}
						</p>
						{#if issue.decision.justification}
							<p class="max-w-[58ch] text-14 break-words whitespace-pre-wrap text-text">
								{issue.decision.justification}
							</p>
						{/if}
					{/if}
					{#if issue.own_decisions > 0}
						<OwnDecisions {issue} />
					{/if}
				{/if}
			</dd>
		</dl>
		{#if tab === 'review' && finding.data?.vendor_claims?.length}
			<VendorClaims claims={finding.data.vendor_claims} issue={finding.data.issue} />
		{/if}
		{@render children?.()}
		{#if tab === 'overview' && shown === 'first'}
			<div class="flex flex-col gap-3 border-t border-rule pt-4" data-exposure-cell>
				<h3 class="text-17 font-semibold text-text">
					{reviewFacts.exposure}
				</h3>
				{#key issue.id}<ExposureSummary {issue} first={4} cell />{/key}
			</div>
		{/if}
		<TechnicalDetails
			{issue}
			{loaded}
			order={finding.data?.order}
			orderFailed={finding.isError && !finding.data}
			{checked}
		/>
	</div>
</section>
