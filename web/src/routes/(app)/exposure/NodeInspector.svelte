<!-- The inspector of a node of the map, also as a row of the Table, that is neither a piece of software nor a finding (UX-DR23): a vulnerability, a package, a place or a roll-up. Only Review, of a vulnerability, is lime. -->
<script lang="ts">
	import { resolve } from '$app/paths';
	import ExploitedText from '$lib/design/ExploitedText.svelte';
	import SeverityMarker from '$lib/design/SeverityMarker.svelte';
	import StatusChip from '$lib/design/StatusChip.svelte';
	import { isDeployed, type SoftwareRow } from '$lib/exposure/answer';
	import { packageKey, placeKey, TIER_LIMIT, type MapNode, type Opens } from '$lib/exposure/map';
	import { packageFindings } from '$lib/exposure/table-rows.svelte';
	import type { VendorClaim } from '$lib/issues/issues';
	import { exposure } from '$lib/messages/exposure';
	import { exposureMap } from '$lib/messages/exposure-map';
	import { GROUP_WORDS, issues } from '$lib/messages/issues';
	import { title } from '$lib/software/software';
	import type { Answer } from '$lib/exposure/ask';
	import CentreActions from './CentreActions.svelte';
	import MapSelected from './MapSelected.svelte';
	import WhatToDo from './WhatToDo.svelte';

	let {
		node,
		rows,
		all = true,
		claims,
		centre,
		reviewer,
		partly,
		opening = false,
		open,
		answer,
		only,
		marked = false,
		chosen
	}: {
		node: MapNode;
		answer: Answer;
		/** The link to the centre without its trail; absent without one. */
		only?: string;
		/** The software on the map. */
		rows: SoftwareRow[];
		/** The map has all deployed software of the answer; only a place needs it. */
		all?: boolean;
		claims: Record<string, VendorClaim[]>;
		/** The ID of the software that a fingerprint's answer is about. */
		centre?: string;
		reviewer: boolean;
		/** Which findings of the answer were read, when that is not all of them. */
		partly?: { read: number; total: number };
		opening?: boolean;
		/** Of a roll-up. */
		open?: (opens: Opens) => void;
		/** The map shows it: with its mark, its actions and how we know. */
		marked?: boolean;
		/** The ID of the finding that the Table has selected: a node can have several. */
		chosen?: string;
	} = $props();

	const SHOWN = 5;
	const subject = $derived(node.subject);
	const findings = $derived(subject.kind === 'vulnerability' ? subject.findings : []);
	/** Review opens the row that is selected in the Table, else the first finding that waits, as for a piece of software. */
	const finding = $derived(
		findings.find((one) => one.id === chosen) ??
			findings.find((one) => one.triage_status === 'untriaged') ??
			findings[0]
	);
	const waiting = $derived(findings.filter((one) => one.triage_status === 'untriaged').length);
	const same = $derived(findings.every((one) => one.triage_status === finding?.triage_status));

	const there = $derived.by(() => {
		if (subject.kind === 'package') {
			// Every package on the map of a piece of software is in it, also one that no finding names.
			if (centre) return rows.filter((row) => row.software.id === centre);
			const key = packageKey(subject.entry.package);
			return rows.filter((row) => row.packages.some((one) => packageKey(one.package) === key));
		}
		if (subject.kind !== 'place' && subject.kind !== 'copies' && subject.kind !== 'copy') return [];
		const key = placeKey(subject.place);
		return rows.filter((row) => row.places.some((place) => placeKey(place) === key));
	});
	const more = $derived(
		(subject.kind === 'package' ? subject.entry.software : there.length) -
			Math.min(there.length, SHOWN)
	);
</script>

{#snippet term(name: string, value: string)}
	<dt class="text-text-2">{name}</dt>
	<dd class="text-text">{value}</dd>
{/snippet}

{#snippet show(opens: Opens, hidden: number)}
	<button
		type="button"
		class="inline-flex min-h-button-height w-fit items-center rounded-sm border-b border-chip-hover bg-chip px-4 font-medium text-text hover:bg-chip-hover"
		aria-busy={opening || undefined}
		onclick={() => open?.(opens)}
		data-open-more
	>
		{exposureMap.show(Math.min(TIER_LIMIT, hidden))}
	</button>
{/snippet}

{#snippet status()}
	{#if same && finding}
		<StatusChip status={finding.triage_status} mixed={finding.mixed} places={finding.places} />
	{:else}
		{exposure.notReviewed(waiting, findings.length)}
	{/if}
{/snippet}

<section
	aria-label={node.name}
	class={[
		'grid border-b border-rule',
		subject.kind === 'vulnerability' && 'lg:grid-cols-[3fr_2fr]'
	]}
	data-inspector
	data-node-inspector={subject.kind}
>
	<div class="flex flex-col gap-4 border-rule px-detail-cell-x py-detail-cell-y lg:border-r">
		<h2
			class={[
				'flex flex-wrap items-baseline gap-x-2 gap-y-1 text-20 font-semibold wrap-anywhere text-text',
				subject.kind === 'vulnerability' && 'font-mono font-normal'
			]}
		>
			{node.name}
			{#if node.version}<span class="font-normal text-text-3">{node.version}</span>{/if}
			{#if marked}<span class="ml-auto font-sans"><MapSelected /></span>{/if}
		</h2>
		{#if finding?.sentence}
			<p class="max-w-[58ch] text-15 wrap-anywhere text-text-2">{finding.sentence.text}</p>
		{/if}
		{#if subject.kind === 'more'}
			<p class="max-w-[58ch] text-15 text-text-2">{exposureMap.hidden[subject.opens]}</p>
			{@render show(subject.opens, subject.hidden)}
		{:else if subject.kind === 'rest'}
			<p class="max-w-[58ch] text-15 text-text-2">
				{subject.checked ? exposureMap.hidden.rest : exposureMap.restUnknown}
			</p>
			{@render show('rest', subject.count)}
			{#if centre}
				<!-- eslint-disable svelte/no-navigation-without-resolve -- the path is resolve('/software') with its query -->
				<a
					href="{resolve('/software')}?software={encodeURIComponent(centre)}&tab=packages"
					class="w-fit text-15 font-medium text-forest-ink underline-offset-2 hover:underline"
				>
					<!-- eslint-enable svelte/no-navigation-without-resolve -->
					{exposureMap.seePackages}
				</a>
			{/if}
		{:else}
			<dl
				class="grid grid-cols-1 gap-x-4 gap-y-3 text-15 wrap-anywhere sm:grid-cols-[8rem_minmax(0,1fr)]"
			>
				{#if subject.kind === 'vulnerability'}
					<dt class="text-text-2">{issues.severity}</dt>
					<dd class="flex flex-wrap items-center gap-3 text-14">
						{#if node.severity}
							<SeverityMarker level={node.severity} />
						{:else}
							{GROUP_WORDS.licence}
						{/if}
						{#if node.exploited}<ExploitedText />{/if}
						{#each node.facts.filter(({ text }) => text !== exposureMap.centre) as { text } (text)}<span
								class="font-mono text-13"
							>
								{text}
							</span>{/each}
					</dd>
					<dt class="text-text-2">{exposure.package}</dt>
					<dd class="text-text">
						<ul class="flex flex-col gap-1">
							{#each findings.slice(0, SHOWN) as { id, package: one } (id)}
								<li>{one.name} {one.version}</li>
							{/each}
							{#if findings.length > SHOWN}
								<li class="text-14 text-text-3">
									{exposure.morePackages(findings.length - SHOWN)}
								</li>
							{/if}
						</ul>
					</dd>
				{:else if subject.kind === 'package'}
					{@render term(exposureMap.type, subject.entry.package.type)}
					{#if subject.entry.findings > 0}
						{@render term(exposure.findings, exposure.openFindingsShort(subject.entry.findings))}
					{:else if !marked}
						{@render term(exposure.findings, packageFindings(answer, subject.entry))}
					{:else if rows.every((row) => row.software.state === 'checked')}
						{@render term(exposure.findings, exposure.noFindings)}
					{/if}
				{:else if subject.kind === 'place' || subject.kind === 'copies' || subject.kind === 'copy'}
					{#if subject.kind === 'copy'}
						{@render term(exposureMap.copy, subject.copy.pod)}
						{@render term(exposureMap.container, subject.copy.container)}
					{/if}
					{@render term(exposureMap.cluster, subject.place.cluster)}
					{@render term(exposureMap.namespace, subject.place.namespace)}
					{@render term(
						exposureMap.workload,
						exposureMap.workloadOf(subject.place.workload_name, subject.place.workload_kind)
					)}
					{#if subject.kind !== 'copy'}
						{@render term(exposure.columns.copies, exposureMap.copies(subject.copies))}
					{/if}
				{/if}
				{#if there.length > 0 || more > 0}
					<dt class="text-text-2">
						{subject.kind === 'package' ? exposureMap.softwareWithIt : exposureMap.softwareThere}
					</dt>
					<dd class="text-text">
						<ul class="flex flex-col gap-1" data-software-there>
							{#each there.slice(0, SHOWN) as row (row.software.id)}
								<li>
									{title(row.software)}
									{#if node.deployed !== undefined && !isDeployed(row)}
										<span class="text-text-3">{exposureMap.notDeployed}</span>
									{/if}
								</li>
							{/each}
							{#if more > 0}
								<li class="text-14 text-text-3">{exposureMap.more(more)}</li>
							{/if}
						</ul>
					</dd>
				{/if}
			</dl>
			{#if subject.kind === 'vulnerability' && partly}
				<p class="max-w-[58ch] text-14 text-text-2" data-partly>
					{exposureMap.onlyFindings(partly.read, partly.total)}
				</p>
			{/if}
			{#if (subject.kind === 'place' || subject.kind === 'copies' || subject.kind === 'copy') && !all}
				<p class="max-w-[58ch] text-14 text-text-2">
					{marked ? exposureMap.onlyDrawn : exposureMap.onlyRead}
				</p>
			{/if}
		{/if}
		{#if !finding && marked}<CentreActions {answer} {only} centre={node.centre} />{/if}
	</div>
	{#if finding}
		<WhatToDo
			finding={{
				id: finding.id,
				vulnerability_id: finding.vulnerability_id,
				status: finding.triage_status
			}}
			issue={finding}
			claims={claims[finding.id]}
			{reviewer}
			lime="review"
			{status}
			answer={marked ? answer : undefined}
			{only}
			centre={node.centre}
		/>
	{/if}
</section>
