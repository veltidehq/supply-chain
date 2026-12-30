<!-- The inspector of a piece of software in an answer (EXPERIENCE Exposure): what it is, where it runs and how it got it, then what to do. -->
<script lang="ts">
	import { createQuery } from '@tanstack/svelte-query';
	import { tick } from 'svelte';
	import CopyButton from '$lib/design/CopyButton.svelte';
	import ExploitedText from '$lib/design/ExploitedText.svelte';
	import SeverityMarker from '$lib/design/SeverityMarker.svelte';
	import StatusChip from '$lib/design/StatusChip.svelte';
	import type { Answer } from '$lib/exposure/ask';
	import {
		copiesOf,
		exploitedSeverity,
		findingsAt,
		groupsOf,
		noSeverityWords,
		packagesIn,
		placeWords,
		reported,
		reviewAt,
		toReview,
		whereLine,
		type SoftwareRow
	} from '$lib/exposure/answer';
	import { lastPart } from '$lib/exposure/map';
	import { loadFinding, settled } from '$lib/issues/issues';
	import { exposure } from '$lib/messages/exposure';
	import { exposureMap } from '$lib/messages/exposure-map';
	import { number } from '$lib/messages/home';
	import { GROUP_WORDS } from '$lib/messages/issues';
	import { software } from '$lib/messages/software';
	import { title } from '$lib/software/software';
	import MapSelected from './MapSelected.svelte';
	import WhatToDo from './WhatToDo.svelte';

	let {
		answer,
		row,
		reviewer,
		now,
		centre = false,
		marked = false,
		only
	}: {
		answer: Answer;
		row: SoftwareRow;
		reviewer: boolean;
		now: number;
		/** The whole answer is about it (a fingerprint): its findings in one line, and Open software is lime. */
		centre?: boolean;
		/** It is the selected node of the map. */
		marked?: boolean;
		/** The link to the centre of the map without its trail; absent without one. */
		only?: string;
	} = $props();

	const SHOWN = 5;
	const known = $derived(reported(answer));
	const findings = $derived(centre ? [] : findingsAt(row));
	const finding = $derived(centre ? undefined : toReview(row));
	const review = $derived(reviewAt(row));
	const listed = $derived(answer.findings.items.find(({ issue }) => issue.id === finding?.id));
	// Only a finding after the first page of the answer needs its own read.
	const detail = createQuery(() => ({
		queryKey: ['findings', 'detail', finding?.id, 'exposure'],
		queryFn: ({ signal }: { signal: AbortSignal }) =>
			loadFinding(settled(signal), finding?.id ?? ''),
		enabled: finding !== undefined && listed === undefined && answer.status === 'completed',
		staleTime: 60_000
	}));
	const packages = $derived(packagesIn(row));
	/** The ID of the software whose places all show: other software starts with the first ones. */
	let opened = $state<string>();
	const places = $derived(opened === row.software.id ? row.places : row.places.slice(0, SHOWN));
	let list = $state<HTMLElement>();
	async function showPlaces() {
		opened = row.software.id;
		await tick();
		// The button goes away, so the focus moves to the first place that came.
		list?.querySelectorAll('li')[SHOWN]?.focus();
	}
	const highest = $derived(exploitedSeverity(answer));
	const open = $derived(
		answer.counts.findings > 0
			? exposure.openBySeverity(
					answer.counts.findings,
					groupsOf(answer).map(({ group, count }) =>
						exposureMap.severity(group, count, group === 'exploited' ? highest : undefined)
					)
				)
			: noSeverityWords(row)
	);
</script>

{#snippet more(words: string)}<li class="text-14 text-text-3">{words}</li>{/snippet}

{#snippet status()}
	{#if review && 'status' in review}
		<StatusChip status={review.status} />
	{:else if review}
		{review.words}
	{:else}
		{noSeverityWords(row)}
	{/if}
{/snippet}

<section
	aria-label={title(row.software)}
	class="grid border-b border-rule lg:grid-cols-[3fr_2fr]"
	data-inspector
>
	<div class="flex flex-col gap-4 border-rule px-detail-cell-x py-detail-cell-y lg:border-r">
		<h2
			class="flex flex-wrap items-baseline gap-x-2 gap-y-1 text-20 font-semibold wrap-anywhere text-text"
		>
			{lastPart(row.software.name)}
			<span class="font-normal text-text-3">{row.software.version}</span>
			{#if marked}<MapSelected />{/if}
		</h2>
		<dl
			class="grid grid-cols-1 gap-x-4 gap-y-3 text-15 wrap-anywhere sm:grid-cols-[8rem_minmax(0,1fr)]"
		>
			<dt class="text-text-2">{software.name}</dt>
			<dd class="text-text">{row.software.name}</dd>
			<dt class="text-text-2">{software.fingerprint}</dt>
			<dd class="flex flex-wrap items-center gap-3">
				<span class="font-mono text-13 break-all text-text">{row.digest}</span>
				<CopyButton value={row.digest} label={software.copyFingerprint} />
			</dd>
			<dt class="text-text-2">{software.runsIn}</dt>
			<dd class="text-text">
				{#if known && row.places.length > 0}
					<ul class="flex flex-col gap-1" bind:this={list} data-runs-in>
						{#each places as place, at (at)}
							<li tabindex="-1">
								{placeWords(place)}
								<span class="text-text-3">{software.locationCopies(place.copies)}</span>
							</li>
						{/each}
					</ul>
					{#if row.places.length > places.length}
						<button
							type="button"
							class="inline-flex min-h-button-height-sm items-center font-medium text-forest-ink underline-offset-2 hover:underline"
							onclick={showPlaces}
						>
							{exposure.showPlaces(row.places.length - places.length)}
						</button>
					{/if}
				{:else}
					{whereLine(row, known, now)}
				{/if}
			</dd>
			<dt class="text-text-2">{software.copies}</dt>
			<dd class="text-text">{known ? number(copiesOf(row)) : exposure.notKnown}</dd>
			{#if centre}
				<dt class="text-text-2">{exposure.findings}</dt>
				<dd class="text-text">{open}</dd>
			{:else}
				<dt class="text-text-2">{exposure.howItGotIt}</dt>
				<dd class="text-text">
					<ul class="flex flex-col gap-1">
						{#each packages.slice(0, SHOWN) as name, at (at)}<li>{name}</li>{/each}
						{#if packages.length > SHOWN}
							{@render more(exposure.morePackages(packages.length - SHOWN))}
						{/if}
					</ul>
				</dd>
			{/if}
			{#if findings.length > 1}
				<dt class="text-text-2">{exposure.findings}</dt>
				<dd class="text-text">
					<ul class="flex flex-col gap-1.5" data-findings-here>
						{#each findings.slice(0, SHOWN) as one (one.id)}
							<li class="flex flex-wrap items-center gap-x-3 gap-y-1 text-14">
								{#if one.severity}
									<SeverityMarker level={one.severity} />
								{:else}
									{GROUP_WORDS.licence}
								{/if}
								{#if one.kev}<ExploitedText />{/if}
								<span class="font-mono text-13">{one.vulnerability_id}</span>
								<StatusChip status={one.status} />
							</li>
						{/each}
						{#if findings.length > SHOWN}
							{@render more(exposure.findingsMore(findings.length - SHOWN))}
						{/if}
					</ul>
				</dd>
			{/if}
		</dl>
	</div>
	<WhatToDo
		{finding}
		issue={listed?.issue ?? detail.data?.issue}
		claims={listed?.vendor_claims ?? detail.data?.vendor_claims}
		failed={detail.isError}
		software={row.software.id}
		{reviewer}
		lime={centre ? 'software' : 'review'}
		status={centre ? undefined : status}
		answer={marked ? answer : undefined}
		{only}
		{centre}
	/>
</section>
