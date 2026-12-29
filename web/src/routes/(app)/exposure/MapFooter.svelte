<!-- The footer of the Exposure map (UX-DR23): the legend, the zoom, what is not on the map, and a roll-up that could not be read. -->
<script lang="ts">
	import Minus from '@lucide/svelte/icons/minus';
	import Plus from '@lucide/svelte/icons/plus';
	import InlineError from '$lib/design/InlineError.svelte';
	import type { ExposureMap } from '$lib/exposure/map';
	import { exposureMap } from '$lib/messages/exposure-map';

	let {
		map,
		note,
		failed,
		zoom,
		fit
	}: {
		map: ExposureMap;
		/** What the map leaves out. */
		note?: string;
		failed?: { message: string; retry: () => void };
		zoom: (closer: boolean) => void;
		fit: () => void;
	} = $props();

	const lines = $derived(new Set(map.edges.map(({ dashed }) => dashed)));
	const known = $derived(map.nodes.some(({ deployed }) => deployed !== undefined));
	const vulnerabilities = $derived(
		map.nodes.filter(
			({ subject, severity }) => subject.kind === 'vulnerability' && severity !== 'licence'
		)
	);
	const circles = $derived(
		[true, false].filter((exploited) =>
			vulnerabilities.some((one) => (one.exploited ?? false) === exploited)
		)
	);
	const button =
		'grid h-button-height-sm min-w-button-height-sm place-items-center px-2 text-text-2 -outline-offset-2 hover:bg-row-hover hover:text-text';
</script>

<div class="flex flex-col gap-3 border-y border-rule px-7 py-3 text-13 text-text-2" data-map-footer>
	<div class="flex flex-wrap items-center gap-x-5 gap-y-2">
		<ul class="flex flex-wrap items-center gap-x-5 gap-y-2" aria-label={exposureMap.legend}>
			{#if known && lines.has(false)}
				<li class="inline-flex items-center gap-2">
					<svg class="h-2 w-6" viewBox="0 0 24 8" aria-hidden="true">
						<path d="M1 4H23" stroke-width="1.2" class="stroke-forest-2" />
					</svg>
					{exposureMap.deployed}
				</li>
			{/if}
			{#if known && lines.has(true)}
				<li class="inline-flex items-center gap-2">
					<svg class="h-2 w-6" viewBox="0 0 24 8" aria-hidden="true">
						<path d="M1 4H23" stroke-width="1.3" stroke-dasharray="3 4" class="stroke-slate-dot" />
					</svg>
					{exposureMap.notDeployed}
				</li>
			{/if}
			<li class="inline-flex items-center gap-2">
				<svg class="size-3.5" viewBox="0 0 14 14" aria-hidden="true">
					<circle cx="7" cy="7" r="5" stroke-width="1.5" class="fill-lime stroke-forest" />
				</svg>
				{exposureMap.selected}
			</li>
			{#if map.cameFrom !== undefined}
				<li class="inline-flex items-center gap-2">
					<svg class="size-4.5" viewBox="-9 -9 18 18" aria-hidden="true">
						<circle r="8" stroke-width="1.2" class="fill-canvas stroke-forest-2" />
						<circle r="4" class="fill-forest-ink" />
					</svg>
					{exposureMap.cameFromLegend}
				</li>
			{/if}
			{#each circles as exploited (exploited)}
				<li class="inline-flex items-center gap-2">
					<svg class="size-4.5" viewBox="-9 -9 18 18" aria-hidden="true">
						<circle r="8" stroke-width="1.2" class="fill-clay-wash stroke-clay-dot" />
						{#if exploited}
							<path
								d="M-5 0h2l1.4-3.4 2.8 6.8L2.6 0H5"
								fill="none"
								stroke-width="1.3"
								stroke-linecap="round"
								stroke-linejoin="round"
								class="stroke-clay"
							/>
						{/if}
					</svg>
					{exploited
						? exposureMap.vulnerabilityExploited(vulnerabilities.length === 1)
						: exposureMap.vulnerability(vulnerabilities.length === 1)}
				</li>
			{/each}
		</ul>
		<div
			role="group"
			aria-label={exposureMap.zoom}
			class="ml-auto inline-flex divide-x divide-rule rounded-sm border border-rule"
		>
			<button
				type="button"
				class={button}
				aria-label={exposureMap.zoomIn}
				onclick={() => zoom(true)}
			>
				<Plus class="size-4" aria-hidden="true" />
			</button>
			<button
				type="button"
				class={button}
				aria-label={exposureMap.zoomOut}
				onclick={() => zoom(false)}
			>
				<Minus class="size-4" aria-hidden="true" />
			</button>
			<button type="button" class={[button, 'px-3 text-13 font-medium']} onclick={fit}>
				{exposureMap.fit}
			</button>
		</div>
	</div>
	{#if failed}<InlineError message={failed.message} onRetry={failed.retry} />{/if}
	{#if note}
		<p class="flex items-baseline gap-2" data-map-note>
			<span class="size-2 shrink-0 rounded-full bg-slate-dot" aria-hidden="true"></span>
			{note}
		</p>
	{/if}
</div>
