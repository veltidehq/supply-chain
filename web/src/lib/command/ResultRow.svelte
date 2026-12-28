<!-- What a palette row says (DESIGN.md command-palette): the label with the matched text underlined; at the right a finding's marker, severity and key ID, or where software runs. -->
<script lang="ts">
	import ExploitedText from '$lib/design/ExploitedText.svelte';
	import SeverityMarker from '$lib/design/SeverityMarker.svelte';
	import { GROUP_WORDS } from '$lib/messages/issues';
	import type { Action, Found } from './registry';

	let {
		action,
		range,
		active
	}: {
		action: Action | Found;
		range: [start: number, end: number] | null;
		/** The highlighted row is forest, where the marker colours lose their contrast. */
		active: boolean;
	} = $props();

	const label = $derived(action.label);
	const aside = $derived('aside' in action ? action.aside : undefined);
</script>

<!-- No space between the parts: the text of a plain action is its label alone. -->
<!-- prettier-ignore -->
<span class="min-w-0 wrap-anywhere">{#if range}{label.slice(0, range[0])}<span class="underline underline-offset-3">{label.slice(range[0], range[1])}</span>{label.slice(range[1])}{:else}{label}{/if}</span>{#if aside}
	<span
		class={[
			'ml-auto flex shrink-0 flex-wrap items-center justify-end gap-x-3 text-13 max-sm:max-w-1/2',
			active ? 'text-sage' : 'text-text-2'
		]}
	>
		{#if aside.exploited}<ExploitedText selected={active} />{/if}
		{#if aside.severity === 'licence'}
			{GROUP_WORDS.licence}
		{:else if aside.severity}
			<SeverityMarker level={aside.severity} selected={active} />
		{/if}
		{#if aside.id}<span class="font-mono text-12">{aside.id}</span>{/if}
		{aside.words}
	</span>
{/if}
