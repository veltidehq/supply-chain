<!-- "What to do" in the inspector (EXPERIENCE Exposure): the fix, the review status, what vendors say, then Review and Open software. One of the two is lime; an auditor has no Review. -->
<script lang="ts">
	import type { Snippet } from 'svelte';
	import { resolve } from '$app/paths';
	import type { FindingAt } from '$lib/exposure/answer';
	import { issuesQuery } from '$lib/issues/filters';
	import type { FindingGroup, VendorClaim } from '$lib/issues/issues';
	import { whatToDo } from '$lib/issues/review';
	import VendorClaims from '$lib/issues/VendorClaims.svelte';
	import { exposure } from '$lib/messages/exposure';
	import { issues } from '$lib/messages/issues';
	import { review, reviewFacts } from '$lib/messages/review';
	import type { Answer } from '$lib/exposure/ask';
	import CentreActions from './CentreActions.svelte';

	let {
		finding,
		issue,
		claims = [],
		failed = false,
		software,
		reviewer,
		lime,
		status,
		answer,
		only,
		centre = false
	}: {
		/** The finding that Review opens; absent for software without one. */
		finding?: Pick<FindingAt, 'id' | 'vulnerability_id' | 'status'>;
		/** Its details; absent while they load. */
		issue?: FindingGroup;
		claims?: VendorClaim[];
		/** The details could not be read. */
		failed?: boolean;
		/** The ID of the software that the row is about; absent for a vulnerability. */
		software?: string;
		reviewer: boolean;
		lime: 'review' | 'software';
		/** Absent for software that the whole answer is about. */
		status?: Snippet;
		/** Under a map only: the answer that it draws. */
		answer?: Answer;
		/** The link to the centre of the map without its trail; absent without one. */
		only?: string;
		/** It is about the centre of the map. */
		centre?: boolean;
	} = $props();

	const uid = $props.id();
	const base =
		'inline-flex min-h-button-height items-center rounded-sm border-b px-4 font-medium text-text';
	const grey = `${base} border-chip-hover bg-chip hover:bg-chip-hover`;
	const primary =
		'inline-flex min-h-button-height items-center rounded-sm bg-primary px-4 font-medium text-primary-foreground hover:bg-lime-hover';
</script>

<section
	aria-labelledby="do-{uid}"
	class="flex flex-col gap-4 px-detail-cell-x py-detail-cell-y"
	data-what-to-do
>
	<h3 id="do-{uid}" class="text-17 font-semibold text-text">{reviewFacts.whatToDo}</h3>
	<dl
		class="grid grid-cols-1 gap-x-4 gap-y-3 text-15 wrap-anywhere sm:grid-cols-[8rem_minmax(0,1fr)] lg:grid-cols-1 2xl:grid-cols-[8rem_minmax(0,1fr)]"
	>
		{#if finding}
			<dt class="text-text-2">{issues.theFix}</dt>
			<dd class="flex flex-col gap-0.5 text-text">
				{#if issue}
					{whatToDo(issue)}
				{:else if failed}
					{exposure.theFixFailed}
				{:else}
					<span aria-busy="true" class="text-text-3">…</span>
				{/if}
				<span class="font-mono text-12 text-text-3">{finding.vulnerability_id}</span>
			</dd>
		{/if}
		{#if status}
			<dt class="text-text-2">{issues.reviewStatus}</dt>
			<dd class="flex flex-col items-start gap-1.5 text-text">{@render status()}</dd>
		{/if}
	</dl>
	{#if issue && claims.length > 0}
		<VendorClaims {claims} {issue} />
	{/if}
	<!-- eslint-disable svelte/no-navigation-without-resolve -- both paths are resolved, with their query -->
	<div class="flex flex-wrap gap-3">
		{#if finding && reviewer}
			<a
				href="{resolve('/findings')}{issuesQuery(
					{ review: finding.status === 'untriaged' ? 'not-reviewed' : 'all' },
					finding.id,
					software
				)}"
				class={lime === 'review' ? primary : grey}
				data-review
			>
				{review.open}
			</a>
		{/if}
		{#if software}
			<a
				href="{resolve('/software')}?software={encodeURIComponent(software)}"
				class={lime === 'software' ? primary : grey}
				data-open-software
			>
				{exposure.openSoftware}
			</a>
		{/if}
	</div>
	<!-- eslint-enable svelte/no-navigation-without-resolve -->
	{#if answer}<CentreActions {answer} {only} {centre} />{/if}
</section>
