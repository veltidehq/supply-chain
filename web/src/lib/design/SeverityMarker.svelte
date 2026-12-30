<!-- Severity (DESIGN.md severity-marker, Q4): the word and a 4-step bar marker in text colour; no fills, no red. -->
<script lang="ts">
	import { SEVERITY_WORDS, type Severity } from '$lib/messages/issues';

	let {
		level,
		selected = false,
		heading = false
	}: {
		level: Severity;
		/** On a forest selection the word and the bars turn sage-hi. */
		selected?: boolean;
		/** In a group heading: 5×15px bars and the word in text colour. */
		heading?: boolean;
	} = $props();

	const LIT: Record<Severity, number> = {
		critical: 4,
		high: 3,
		medium: 2,
		low: 1,
		negligible: 0,
		unrated: 0
	};
	const COLOUR: Record<Severity, string> = {
		critical: 'text-clay',
		high: 'text-amber',
		medium: 'text-slate',
		low: 'text-forest-ink',
		negligible: 'text-text-3',
		unrated: 'text-text-3'
	};

	/** The class of bar `index`: lit, unlit, Negligible's slate-dot or Not rated yet's dashed edge. */
	function bar(index: number): string {
		if (level === 'unrated') return 'border border-dashed border-text-3';
		if (level === 'negligible') return 'bg-slate-dot';
		return index < LIT[level] ? 'bg-current' : 'bg-current/22';
	}
</script>

<span
	class={['inline-flex items-center gap-1.5', selected ? 'text-sage-hi' : COLOUR[level]]}
	data-severity={level}
>
	<span class="inline-flex items-end gap-0.5" aria-hidden="true" data-bars>
		{#each [0, 1, 2, 3] as index (index)}
			<span
				class={[heading ? 'h-3.75 w-1.25' : 'h-2.75 w-1', 'rounded-[1px]', bar(index)]}
				data-lit={index < LIT[level]}
			></span>
		{/each}
	</span>
	{#if heading}<span class="text-text">{SEVERITY_WORDS[level]}</span>{:else}{SEVERITY_WORDS[
			level
		]}{/if}
</span>
