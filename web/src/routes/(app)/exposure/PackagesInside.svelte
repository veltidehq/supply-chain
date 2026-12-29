<!-- The packages of the software that an answer is centred on (EXPERIENCE "Moving around the map"): how many there are, how many have no finding, and where all of them are listed. -->
<script lang="ts">
	import { resolve } from '$app/paths';
	import type { SoftwareRow } from '$lib/exposure/answer';
	import type { Answer } from '$lib/exposure/ask';
	import { exposureMap } from '$lib/messages/exposure-map';
	import { number } from '$lib/messages/home';

	let {
		answer,
		row,
		without
	}: {
		answer: Answer;
		row: SoftwareRow;
		/** How many have no finding; absent while that is not read. */
		without?: number;
	} = $props();

	const uid = $props.id();
	const count = $derived(
		without === undefined ? row.software.package_count : answer.packages.length + without
	);
</script>

{#if count}
	<section
		aria-labelledby="packages-{uid}"
		class="border-b border-rule px-list-gutter py-5"
		data-packages-inside
	>
		<h2 id="packages-{uid}" class="pb-2 text-14 font-semibold text-text">
			{exposureMap.inside.package}
			<span class="font-normal text-text-3">{number(count)}</span>
		</h2>
		<p class="text-14 text-text-2">
			{#if row.software.state !== 'checked'}
				{exposureMap.restUnknown}
			{:else if without}
				{exposureMap.without(without)}
			{/if}
			<!-- eslint-disable svelte/no-navigation-without-resolve -- the path is resolve('/software') with its query -->
			<a
				href="{resolve('/software')}?software={encodeURIComponent(row.software.id)}&tab=packages"
				class="font-medium text-forest-ink underline underline-offset-2"
			>
				<!-- eslint-enable svelte/no-navigation-without-resolve -->
				{exposureMap.seePackages}
			</a>
		</p>
	</section>
{/if}
