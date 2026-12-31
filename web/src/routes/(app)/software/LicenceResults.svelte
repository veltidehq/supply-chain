<!-- The licence results of one piece of software, over its packages (Story 7.2): a line for each source, how many packages differ, and the packages that only a direct reading found. -->
<script lang="ts">
	import LicenceMarker from '$lib/design/LicenceMarker.svelte';
	import { licences as words } from '$lib/messages/software';
	import { differingLine, type ResultLine } from '$lib/software/licences';
	import type { ArtifactDetail } from '$lib/software/software';

	let { detail, results }: { detail: ArtifactDetail; results: ResultLine[] } = $props();

	const differing = $derived(differingLine(detail));
</script>

<div
	class="flex flex-col gap-1 px-detail-cell-x py-detail-cell-y text-14 text-text-2"
	data-licence-results
>
	{#each results as { text, from, extra } (from)}
		<p class="break-words" data-licences>{text}<span class="text-text-3">{` · ${from}`}</span></p>
		{#if extra}
			<details data-not-in-sbom>
				<summary class="w-fit cursor-pointer">{words.notInSbom(extra.count)}</summary>
				{#if extra.count > extra.items.length}
					<p class="mt-1 text-text-3">{words.first(extra.items.length)}</p>
				{/if}
				<ul class="mt-1 flex flex-col gap-1">
					{#each extra.items as item (`${item.name}@${item.version}@${item.type}`)}
						<li class="flex flex-wrap gap-x-4 gap-y-1">
							<span class="break-all">
								{item.name}
								<span class="text-text-3">{item.version} · {item.type}</span>
							</span>
							{#each item.licenses as { value } (value)}
								<LicenceMarker {value} />
							{:else}
								<span class="text-text-3">{words.none}</span>
							{/each}
						</li>
					{/each}
				</ul>
			</details>
		{/if}
	{/each}
	{#if differing}<p data-licences-differ>{differing}</p>{/if}
</div>
