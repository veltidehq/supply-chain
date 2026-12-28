<!-- The list reading of an answer (EXPERIENCE Exposure): Deployed N, Not deployed N, the software of the page; the gap row and the pager follow it. -->
<script lang="ts">
	import ExploitedText from '$lib/design/ExploitedText.svelte';
	import SeverityMarker from '$lib/design/SeverityMarker.svelte';
	import type { Answer } from '$lib/exposure/ask';
	import {
		exploitedAt,
		isDeployed,
		noFindingWords,
		reported,
		whereLine,
		worst,
		type SoftwareRow
	} from '$lib/exposure/answer';
	import { exposure } from '$lib/messages/exposure';
	import { number } from '$lib/messages/home';
	import { GROUP_WORDS } from '$lib/messages/issues';
	import { software } from '$lib/messages/software';

	let {
		answer,
		rows,
		selectedId,
		complete,
		now,
		href
	}: {
		answer: Answer;
		rows: SoftwareRow[];
		selectedId?: string;
		/** Before that the counts can still grow, so none shows. */
		complete: boolean;
		now: number;
		href: (id: string) => string;
	} = $props();

	const known = $derived(reported(answer));
	const counts = $derived(answer.counts);

	/** Not deployed software sorts last, so a page can end before its first row. */
	const later = $derived(
		complete && known && rows.length > 0 && rows.every(isDeployed)
			? counts.software - (counts.deployed ?? 0)
			: 0
	);

	/** The heading above row `at`: the first row of each part on the page. */
	function heading(at: number): { label: string; count: number; dashed: boolean } | undefined {
		if (!known)
			return at === 0
				? { label: exposure.softwareGroup, count: counts.software, dashed: false }
				: undefined;
		const deployed = isDeployed(rows[at]);
		if (at > 0 && isDeployed(rows[at - 1]) === deployed) return undefined;
		return deployed
			? { label: software.deployedGroup, count: counts.deployed ?? 0, dashed: false }
			: {
					label: software.notDeployedGroup,
					count: counts.software - (counts.deployed ?? 0),
					dashed: at > 0
				};
	}
</script>

<div data-exposure-list>
	{#each rows as row, at (row.software.id)}
		{@const current = row.software.id === selectedId}
		{@const group = heading(at)}
		{@const severity = worst(row)}
		{#if group}
			<h2
				class={[
					'flex items-baseline gap-2 px-list-gutter pt-5 pb-2 text-14 font-semibold text-text',
					group.dashed && 'border-t border-dashed border-rule'
				]}
				data-group
			>
				{group.label}
				{#if complete}<span class="font-normal text-text-3">{number(group.count)}</span>{/if}
			</h2>
		{/if}
		<!-- eslint-disable svelte/no-navigation-without-resolve -- the page passes a resolved path with its query -->
		<a
			href={href(row.software.id)}
			data-sveltekit-noscroll
			data-sveltekit-keepfocus
			aria-current={current ? 'true' : undefined}
			class={[
				'flex items-center gap-4 border-t px-list-gutter py-row-y -outline-offset-2',
				current
					? 'border-forest bg-forest text-on-forest focus-visible:outline-lime'
					: 'border-rule hover:bg-row-hover'
			]}
			data-exposure-row
		>
			<!-- eslint-enable svelte/no-navigation-without-resolve -->
			<div class="flex min-w-0 flex-1 flex-col gap-1">
				<p class={['truncate text-15 font-semibold', current ? 'text-on-forest' : 'text-text']}>
					{row.software.name}
					<span class={['font-normal', current ? 'text-sage' : 'text-text-3']}>
						{row.software.version}
					</span>
				</p>
				<p class={['truncate text-14', current ? 'text-sage' : 'text-text-2']}>
					{whereLine(row, known, now)}
				</p>
				{#if exploitedAt(row)}<ExploitedText selected={current} />{/if}
			</div>
			<span class={['max-w-32 shrink-0 text-right text-14', current ? 'text-sage' : 'text-text-3']}>
				{#if severity === 'licence'}
					{GROUP_WORDS.licence}
				{:else if severity}
					<SeverityMarker level={severity} selected={current} />
				{:else}
					{noFindingWords(row)}
				{/if}
			</span>
		</a>
	{/each}
	{#if later > 0}
		<div class="border-t border-dashed border-rule px-list-gutter pt-5 pb-4">
			<h2 class="flex items-baseline gap-2 text-14 font-semibold text-text" data-group>
				{software.notDeployedGroup}
				<span class="font-normal text-text-3">{number(later)}</span>
			</h2>
			<p class="mt-1 text-14 text-text-2">{exposure.onLaterPages}</p>
		</div>
	{/if}
</div>
