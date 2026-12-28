<!-- A short Exposure of one finding (EXPERIENCE Exposure → Exposure tab): how much software has it, deployed or not, and the first places; the link opens the full page for its package version. A tab on Home and Findings, a cell in Home's Overview. -->
<script lang="ts">
	import { resolve } from '$app/paths';
	import { createQuery } from '@tanstack/svelte-query';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import Loaded from '$lib/design/Loaded.svelte';
	import Segmented from '$lib/design/Segmented.svelte';
	import type { FindingGroup } from '$lib/issues/issues';
	import { placeNames, placesQuery, type PlaceReview } from '$lib/issues/places';
	import { exposureQuery } from '$lib/issues/review';
	import { exposure } from '$lib/messages/exposure';
	import { deploymentWords, isDeployed } from '$lib/software/deployment';

	let {
		issue,
		first,
		cell = false
	}: {
		issue: FindingGroup;
		/** How many places show. */
		first: number;
		/** Home's cell: a quiet link in place of the button. */
		cell?: boolean;
	} = $props();

	type Filter = 'all' | 'deployed' | 'not-deployed';
	let filter = $state<Filter>('all');
	const places = createQuery(() => placesQuery(issue, true));

	/** Deployed first, then the server's order by name. */
	const sorted = (all: PlaceReview[]) => [
		...all.filter(isDeployed),
		...all.filter((place) => !isDeployed(place))
	];
	const matches = (all: PlaceReview[]) =>
		sorted(all).filter(
			(place) => filter === 'all' || isDeployed(place) === (filter === 'deployed')
		);
	// Without any deployment no agent has reported, or nothing here can run: neither is "not deployed".
	const deployedOf = (all: PlaceReview[]) =>
		all.some(({ deployment }) => deployment) ? all.filter(isDeployed).length : undefined;
	const option = (of: Filter, label: string, count: number) => ({
		label,
		count,
		pressed: filter === of,
		choose: () => (filter = of)
	});
</script>

<div class="flex flex-col items-start gap-4" data-exposure-summary>
	<Loaded query={places}>
		{#snippet skeleton()}
			<div class="flex flex-col gap-3">
				<Skeleton class="h-5 w-72 max-w-full" />
				<Skeleton class="h-16 w-72 max-w-full" />
			</div>
		{/snippet}
		{#snippet children(all)}
			{@const deployed = deployedOf(all)}
			{@const names = placeNames(all)}
			{@const listed = matches(all)}
			<p class="text-15 text-text">{exposure.summary(all.length, deployed)}</p>
			{#if deployed !== undefined}
				<Segmented
					label={exposure.show}
					options={[
						option('all', exposure.all, all.length),
						option('deployed', exposure.deployed, deployed),
						option('not-deployed', exposure.notDeployedFilter, all.length - deployed)
					]}
				/>
			{/if}
			{#if listed.length > 0}
				<ul class="flex w-full flex-col gap-2 text-14">
					{#each listed.slice(0, first) as place (place.artifact_id)}
						<li class="flex flex-wrap gap-x-3 wrap-anywhere" data-place>
							<span class="font-medium text-text">{names.get(place.artifact_id)}</span>
							{#if place.deployment}
								<span class="text-text-2">
									{deploymentWords(place.deployment, places.dataUpdatedAt)}
								</span>
							{/if}
						</li>
					{/each}
					{#if listed.length > first}
						<li class="text-text-3" data-more>{exposure.placesMore(listed.length - first)}</li>
					{/if}
				</ul>
			{:else}
				<p class="text-14 text-text-2">{exposure.noneHere(filter === 'deployed')}</p>
			{/if}
		{/snippet}
	</Loaded>
	<!-- eslint-disable svelte/no-navigation-without-resolve -- the path is resolve('/exposure') with its query -->
	<a
		href="{resolve('/exposure')}{exposureQuery(issue)}"
		class={cell
			? 'text-14 font-medium text-forest-ink underline-offset-2 hover:underline'
			: 'inline-flex min-h-button-height items-center rounded-sm border-b border-chip-hover bg-chip px-4 font-medium text-text hover:bg-chip-hover'}
		data-open-exposure
	>
		<!-- eslint-enable svelte/no-navigation-without-resolve -->
		{cell ? exposure.seeAll(issue.places) : exposure.open}
	</a>
</div>
