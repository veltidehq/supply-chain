<!-- The answer slot without an answer (EXPERIENCE State Patterns, UX-DR40): no question, one that is asked, an ID without data, text that is no question, or a failure. None of them gives a count. -->
<script lang="ts">
	import InlineError from '$lib/design/InlineError.svelte';
	import type { Shown } from '$lib/exposure/answer';
	import { exposure } from '$lib/messages/exposure';

	let {
		state,
		inside,
		again
	}: {
		state: Exclude<Shown, { answer: unknown }>;
		/** The question is about a fingerprint. */
		inside: boolean;
		again: () => void;
	} = $props();

	const words = 'max-w-[62ch] text-24 leading-[1.3] tracking-[-0.02em] wrap-anywhere text-text';
</script>

{#if state.kind === 'none'}
	<div class="flex flex-col gap-3" data-answer="none">
		<p class={words}>{exposure.prompt}</p>
		<p class="flex flex-wrap gap-x-2 font-mono text-13 text-text-2">
			{#each exposure.examples as example, at (example)}
				{#if at > 0}<span aria-hidden="true">·</span>{/if}<span>{example}</span>
			{/each}
		</p>
	</div>
{:else if state.kind === 'asking'}
	<p class={words} data-answer="asking">
		{inside ? exposure.askingInside : exposure.asking}
	</p>
{:else if state.kind === 'unknown'}
	<div class="flex flex-col items-start gap-3" data-answer="unknown">
		<div>
			{#if state.updated}
				<p class={words}>{exposure.noData(state.id)}</p>
				<p class="mt-2 text-14 text-text-2">{exposure.dataUpdated(state.updated)}</p>
			{:else}
				<p class={words}>{exposure.noDataYet(state.id)}</p>
			{/if}
		</div>
		<!-- Asks against the latest data; it scans nothing again. -->
		<button
			type="button"
			class="min-h-button-height rounded-sm bg-primary px-4 font-medium text-primary-foreground hover:bg-lime-hover"
			onclick={again}
		>
			{exposure.checkAgain}
		</button>
	</div>
{:else if state.kind === 'not-a-question'}
	<p class="max-w-[72ch] text-17 wrap-anywhere text-text" role="alert" data-answer="not-a-question">
		{state.reason}
	</p>
{:else}
	<div class="flex max-w-[72ch] flex-col gap-3" data-answer="failed">
		<p class={words}>{exposure.failed}</p>
		<InlineError message={state.reason} onRetry={again} />
	</div>
{/if}
