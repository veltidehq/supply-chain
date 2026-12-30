<!-- The answer in words first, then its meta line and the deployed split (UX-DR23); while the question still runs, how far it is and no count (UX-DR32). -->
<script lang="ts">
	import Activity from '@lucide/svelte/icons/activity';
	import GroupMarker from '$lib/design/GroupMarker.svelte';
	import SeverityMarker from '$lib/design/SeverityMarker.svelte';
	import type { Answer } from '$lib/exposure/ask';
	import {
		answeredWords,
		exploitedSeverity,
		groupsOf,
		onlyScore,
		sentences
	} from '$lib/exposure/answer';
	import { exposure } from '$lib/messages/exposure';
	import { number } from '$lib/messages/home';
	import { issues } from '$lib/messages/issues';
	import { software } from '$lib/messages/software';
	import Emphasis from './Emphasis.svelte';

	let { answer, kind }: { answer: Answer; kind: 'running' | 'nothing-checked' | 'answer' } =
		$props();

	const counts = $derived(answer.counts);
	const exploited = $derived(counts.groups.exploited);
	const severity = $derived(exploitedSeverity(answer));
	const groups = $derived(groupsOf(answer).filter(({ group }) => group !== 'exploited'));
	const one = $derived(counts.findings === 1);
	const score = $derived(onlyScore(answer));
	const answered = $derived(answeredWords(answer));
	const split = $derived(
		answer.query.kind !== 'digest' &&
			answer.query.kind !== 'place' &&
			counts.software > 0 &&
			counts.deployed !== undefined
			? [
					{ label: software.deployedGroup, count: counts.deployed, dashed: false },
					{
						label: software.notDeployedGroup,
						count: counts.software - counts.deployed,
						dashed: true
					}
				]
			: []
	);
	const words = 'text-24 leading-[1.3] tracking-[-0.02em] wrap-anywhere text-text';
</script>

<div class="flex flex-wrap items-end justify-between gap-x-12 gap-y-5" data-answer={kind}>
	<div class="flex max-w-[68ch] min-w-0 flex-col gap-3">
		<div data-answer-words>
			{#if kind === 'running'}
				<p class={words}>{exposure.checking(answer.progress.done, answer.progress.total)}</p>
			{:else if kind === 'nothing-checked'}
				<p class={words}>{exposure.nothingChecked}</p>
			{:else}
				<p class={words}><Emphasis text={sentences(answer).join(' ')} /></p>
			{/if}
		</div>
		{#if kind === 'answer'}
			<div class="flex flex-wrap items-center gap-x-4 gap-y-2 text-14 text-text-2" data-answer-meta>
				{#if exploited > 0}
					<span class="inline-flex items-center gap-2">
						<span
							class="inline-flex items-center gap-1.5 rounded-pill bg-clay-wash px-2.5 py-0.5 font-medium text-clay"
						>
							<Activity class="size-3.5" aria-hidden="true" />{one
								? issues.exploited
								: exposure.exploitedOf(exploited, counts.findings)}
						</span>
						<span
							class="rounded-xs bg-chip px-1.5 py-0.5 font-mono text-12 leading-none text-text-2"
							data-kev-tag
						>
							{issues.kevTag}
						</span>
						<!-- With the pill, so that it does not read as the group Critical beside it. -->
						{#if severity}
							{exposure.upTo(severity, exploited)}
							<SeverityMarker level={severity} />
						{/if}
					</span>
				{/if}
				{#each groups as { group, count } (group)}
					<span class="inline-flex items-center gap-1.5">
						<GroupMarker {group} />
						{#if !one}<span class="font-medium text-text">{number(count)}</span>{/if}
					</span>
				{/each}
				{#if score !== undefined}<span>{exposure.cvss(score)}</span>{/if}
				{#if answered}<span>{answered}</span>{/if}
			</div>
		{/if}
	</div>
	{#if kind === 'answer' && split.length > 0}
		<dl class="flex w-64 max-w-full flex-col gap-2 text-14" data-split>
			{#each split as part (part.label)}
				<div class="grid grid-cols-[1fr_auto] gap-x-4 gap-y-1">
					<dt class="text-text-2">{part.label}</dt>
					<dd class="font-medium text-text">{number(part.count)}</dd>
					<!-- Solid and dashed, never only a colour (UX-DR34 g). -->
					<dd class="col-span-2 h-0" aria-hidden="true">
						<div
							class={[
								'border-t-2',
								part.dashed ? 'border-dashed border-slate-dot' : 'border-forest-ink'
							]}
							style:width="{(part.count * 100) / counts.software}%"
						></div>
					</dd>
				</div>
			{/each}
		</dl>
	{/if}
</div>
