<!-- A licence policy to read: its two lists and its two treatments; for the roles that do not change it, and for an earlier version (Story 7.3). -->
<script lang="ts">
	import { licencePolicy as words } from '$lib/messages/policy';
	import type { LicencePolicy } from './licence-policy';

	let { rules }: { rules: Pick<LicencePolicy, 'allow' | 'deny' | 'unlisted' | 'unknown'> } =
		$props();
</script>

<dl class="flex flex-col gap-3 text-14" data-licence-policy-rules>
	{#each ['allow', 'deny'] as const as list (list)}
		<div>
			<dt class="font-medium">{words[list]}</dt>
			{#each rules[list] as entry (entry)}
				<dd class="font-mono text-13 wrap-anywhere">{entry}</dd>
			{:else}
				<dd class="text-text-2">{words.noEntries}</dd>
			{/each}
		</div>
	{/each}
	{#each ['unlisted', 'unknown'] as const as group (group)}
		<div>
			<dt class="font-medium">{words[group]}</dt>
			<dd>{words[rules[group]]}</dd>
		</div>
	{/each}
</dl>
