<!-- The packages of an answer in its Table (UX-DR34): each one that the map draws, with its findings, how much software has it and whether that is deployed. -->
<script lang="ts">
	import type { Answer } from '$lib/exposure/ask';
	import { ids, type AnswerPackage } from '$lib/exposure/map';
	import { packageFindings } from '$lib/exposure/table-rows.svelte';
	import { exposure } from '$lib/messages/exposure';
	import { exposureMap } from '$lib/messages/exposure-map';
	import { number } from '$lib/messages/home';

	let {
		answer,
		runs,
		selectedId,
		href
	}: {
		answer: Answer;
		/** Whether deployed software has it; undefined while software that was not read decides it. */
		runs: (one: AnswerPackage['package']) => boolean | undefined;
		/** The node ID of the selected package. */
		selectedId?: string;
		href: (one: AnswerPackage['package']) => string;
	} = $props();

	const cell = 'px-4 py-table-cell-y align-top first:pl-detail-cell-x last:pr-detail-cell-x';
	const HEADERS = [
		exposure.package,
		exposureMap.type,
		exposure.findings,
		exposureMap.softwareWithIt,
		exposure.columns.deployed
	];
	const NUMBERS: readonly string[] = [exposureMap.softwareWithIt];

	function deployedWords(one: AnswerPackage['package']): string {
		if (answer.counts.deployed === undefined) return exposure.notKnown;
		const deployed = runs(one);
		if (deployed === undefined) return exposure.notKnownYet;
		return deployed ? exposure.yes : exposure.no;
	}
</script>

<!-- Focusable, so that the keyboard can scroll a wide table at a narrow width. -->
<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
<div
	role="region"
	aria-label={exposureMap.inside.package}
	tabindex="0"
	class="overflow-x-auto border-b border-rule -outline-offset-2"
	data-exposure-table
>
	<table class="w-full min-w-xl border-collapse text-left text-14">
		<thead class="bg-paper text-13 text-text-2">
			<tr>
				{#each HEADERS as header (header)}
					<th scope="col" class={['font-medium', cell, NUMBERS.includes(header) && 'text-right']}>
						{header}
					</th>
				{/each}
			</tr>
		</thead>
		<tbody>
			{#each answer.packages as entry (ids.package(entry.package))}
				{@const { name, version, type } = entry.package}
				{@const current = ids.package(entry.package) === selectedId}
				{@const quiet = current ? 'text-sage' : 'text-text-2'}
				<tr
					class={[
						'relative border-t',
						current ? 'border-forest bg-forest text-on-forest' : 'border-rule hover:bg-row-hover'
					]}
					data-exposure-row
				>
					<th scope="row" class={['font-semibold', cell]}>
						<!-- eslint-disable svelte/no-navigation-without-resolve -- the page passes a resolved path with its query -->
						<a
							href={href(entry.package)}
							data-sveltekit-noscroll
							data-sveltekit-keepfocus
							aria-current={current ? 'true' : undefined}
							class={[
								'wrap-anywhere after:absolute after:inset-0',
								current && 'bg-forest focus-visible:outline-lime'
							]}
						>
							<!-- eslint-enable svelte/no-navigation-without-resolve -->
							{name} <span class={['font-normal', quiet]}>{version}</span>
						</a>
					</th>
					<td class={[cell, quiet]}>{type}</td>
					<td class={cell}>{packageFindings(answer, entry)}</td>
					<td class={['text-right', cell]}>{number(entry.software)}</td>
					<td class={cell}>{deployedWords(entry.package)}</td>
				</tr>
			{/each}
		</tbody>
	</table>
</div>
