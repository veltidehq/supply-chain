<!-- The marker of a finding group (DESIGN.md Group heading): the pulse icon for Actively exploited, the scale icon for Licences, else the severity. -->
<script lang="ts">
	import Activity from '@lucide/svelte/icons/activity';
	import Scale from '@lucide/svelte/icons/scale';
	import { GROUP_WORDS, type SeverityGroup } from '$lib/messages/issues';
	import SeverityMarker from './SeverityMarker.svelte';

	let {
		group,
		heading = false
	}: {
		group: SeverityGroup;
		/** In a group heading: the word in text colour. */
		heading?: boolean;
	} = $props();
</script>

{#if group === 'exploited'}
	<span class={['inline-flex items-center gap-1.5', heading ? 'text-text' : 'text-clay']}>
		<Activity class="size-4 text-clay" aria-hidden="true" />{GROUP_WORDS.exploited}
	</span>
{:else if group === 'licence'}
	<span class={['inline-flex items-center gap-1.5', heading ? 'text-text' : 'text-text-2']}>
		<Scale class="size-4 text-text-2" aria-hidden="true" />{GROUP_WORDS.licence}
	</span>
{:else}
	<SeverityMarker level={group} {heading} />
{/if}
