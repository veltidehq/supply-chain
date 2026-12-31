<!-- The licences of one package (Stories 7.1 and 7.2): one time when each result says the same, else one labelled line for each source. -->
<script lang="ts">
	import LicenceMarker from '$lib/design/LicenceMarker.svelte';
	import { LICENCE_FROM, licences as words } from '$lib/messages/software';
	import { apart, licencesSplit, type PackageLicense } from '$lib/software/licences';
	import type { PackageList } from '$lib/software/software';

	let { item }: { item: PackageList['items'][number] } = $props();

	const results = $derived(apart(item));
</script>

{#snippet markers(list: PackageLicense[])}
	{@const [first, rest] = licencesSplit(list)}
	{#if first.length > 0}
		<ul aria-label={words.label} class="flex flex-wrap gap-x-4 gap-y-1">
			{#each first as { value } (value)}
				<li class="min-w-0"><LicenceMarker {value} /></li>
			{/each}
		</ul>
	{:else}
		<p class="text-14 text-text-3">{words.none}</p>
	{/if}
	{#if rest.length > 0}
		<details class="text-14 text-text-2">
			<summary class="w-fit cursor-pointer">{words.more(rest.length)}</summary>
			<ul aria-label={words.label} class="mt-1 flex flex-wrap gap-x-4 gap-y-1">
				{#each rest as { value } (value)}
					<li class="min-w-0"><LicenceMarker {value} /></li>
				{/each}
			</ul>
		</details>
	{/if}
{/snippet}

{#if results.length > 0}
	<dl class="flex flex-col gap-1" data-package-licences>
		{#each results as result (result.source)}
			<div
				class="flex flex-wrap items-baseline gap-x-3 gap-y-1"
				data-licence-source={result.source}
			>
				<dt class="text-13 text-text-3">{LICENCE_FROM[result.source]}</dt>
				<dd class="flex min-w-0 flex-col gap-1">
					{#if result.listed}
						{@render markers(result.licenses)}
					{:else}
						<p class="text-14 text-text-3">{words.notListed}</p>
					{/if}
				</dd>
			</div>
		{/each}
	</dl>
{:else if item.licenses}
	<div class="flex flex-col gap-1" data-package-licences>{@render markers(item.licenses)}</div>
{/if}
