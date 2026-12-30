<!-- A node of the Exposure map (UX-DR23, UX-DR24, UX-DR34): its circle on the line, its name above it and its facts below. A native button, except for the text where nothing runs. -->
<script lang="ts" module>
	import type { Placed } from '$lib/exposure/map-layout';

	export type NodeData = {
		placed: Placed;
		selected: boolean;
		/** Its roll-up is being read. */
		busy: boolean;
		/** The reader moved the map to its centre. */
		moved: boolean;
		hover: (id: string | undefined) => void;
		focus: (id: string, keyboard: boolean) => void;
		activate: (id: string) => void;
	};
</script>

<script lang="ts">
	import type { NodeProps } from '@xyflow/svelte';
	import ArrowLeft from '@lucide/svelte/icons/arrow-left';
	import ExploitedText from '$lib/design/ExploitedText.svelte';
	import SeverityMarker from '$lib/design/SeverityMarker.svelte';
	import { isStop } from '$lib/exposure/map';
	import { CENTRE_RING, px } from '$lib/exposure/map-layout';
	import { exposureMap } from '$lib/messages/exposure-map';
	import { GROUP_WORDS } from '$lib/messages/issues';

	let { data }: NodeProps = $props();

	const { placed, selected, busy, moved, hover, focus, activate } = $derived(data as NodeData);
	const node = $derived(placed.node);
	const kind = $derived(node.subject.kind);
	const middle = $derived({ x: placed.cx - placed.x, y: placed.cy - placed.y });
	// A licence is no vulnerability, so it takes no clay.
	const clay = $derived(kind === 'vulnerability' && node.severity !== undefined);
	/** Beside "Came from here", in the one line that a node has room for: a place needs its workload. */
	const beside = $derived(kind === 'place' ? node.facts.map(({ text }) => text) : []);
	const rollUp = $derived(kind === 'more' || kind === 'rest');
	const quiet = $derived(node.deployed === false || kind === 'note');
	/** Where the words start, from the left edge of the box. */
	const start = $derived(middle.x + (clay ? 20 : 14));
	/** The words of a centre stand under its ring: in the middle, but a vulnerability has no room on its left. */
	const under = $derived(node.centre === true);
	const mid = $derived(under && kind !== 'vulnerability');
	const left = $derived(mid ? undefined : px(under ? 10 : start));
	const line = 'block w-fit max-w-full truncate bg-canvas leading-4.5';
</script>

{#snippet circle()}
	<svg
		class="absolute size-px overflow-visible"
		style:left={px(middle.x)}
		style:top={px(middle.y)}
		aria-hidden="true"
	>
		{#if under}
			<circle
				r={CENTRE_RING}
				fill="none"
				class={['stroke-forest-ink', moved && 'centre-ring']}
				data-centre-ring
			/>
		{/if}
		{#if mid}
			<circle r="18" stroke-width="1.5" class="fill-forest stroke-forest-ink" />
			<circle
				r="6"
				stroke-width="1.5"
				class={['stroke-forest', selected ? 'fill-lime' : 'fill-on-forest']}
			/>
		{:else if clay}
			<circle
				r={node.exploited ? 17 : 12}
				stroke-width="1.5"
				class="fill-clay-wash stroke-clay-dot"
			/>
			{#if node.exploited}
				<path
					d="M-7.5 0h3l2-5 4 10 2-5h4"
					fill="none"
					stroke-width="1.6"
					stroke-linecap="round"
					stroke-linejoin="round"
					class="stroke-clay"
					data-pulse
				/>
			{/if}
			{#if selected}
				<circle cx="11" cy="11" r="5.5" stroke-width="1.5" class="fill-lime stroke-forest" />
			{/if}
		{:else if selected}
			<circle r="11" stroke-width="1.5" class="fill-canvas stroke-forest-ink" />
			<circle r="5.5" stroke-width="1.5" class="fill-lime stroke-forest" />
		{:else if node.cameFrom && !rollUp}
			<circle r="12" stroke-width="1.2" class="fill-canvas stroke-forest-2" />
			<circle r="6" class="fill-forest-ink" />
		{:else if rollUp}
			<circle r="11" class="fill-forest-wash stroke-forest-2" />
			{#if node.cameFrom}
				<circle r="5" class="fill-forest-ink" />
			{:else}
				<path
					d="M-4 0H4M0-4V4"
					stroke-width="1.6"
					stroke-linecap="round"
					class="stroke-forest-ink"
				/>
			{/if}
		{:else if node.deployed === false}
			<circle
				r="5"
				stroke-width="1.3"
				stroke-dasharray="2 2"
				class="fill-canvas stroke-slate-dot"
			/>
		{:else if node.deployed}
			<circle r={kind === 'package' ? 6.5 : 5} class="fill-forest-ink" />
		{:else if kind !== 'note'}
			<circle r="6" stroke-width="1.5" class="fill-canvas stroke-forest-2" />
		{/if}
	</svg>
{/snippet}

{#snippet words()}
	<span
		class={[
			'flex w-fit max-w-full gap-1 bg-canvas leading-4.5',
			quiet ? 'text-text-2' : 'text-text',
			kind === 'vulnerability' ? 'font-normal' : quiet ? 'font-medium' : 'font-semibold',
			kind === 'vulnerability'
				? 'font-mono text-13'
				: kind === 'last' || kind === 'note'
					? 'text-13'
					: 'text-14'
		]}
	>
		<span class="min-w-0 truncate">{node.name}</span>
		<!-- Many versions of one name are what a map often shows, so the name gives way first. -->
		{#if node.version}
			<span class="max-w-3/5 shrink-0 truncate font-normal text-text-3">{node.version}</span>
		{/if}
	</span>
{/snippet}

{#snippet facts()}
	{#if node.subject.kind === 'vulnerability'}
		<span class={[line, 'text-13 text-text-3']}>
			{#if node.severity}
				<SeverityMarker level={node.severity} />
			{:else}
				{GROUP_WORDS.licence}
			{/if}
		</span>
		{#if node.exploited}<span class={line}><ExploitedText /></span>{/if}
	{/if}
	{#if node.cameFrom}
		<span
			class={[line, 'inline-flex items-center gap-1 text-13 font-medium text-text-2']}
			data-came-from
		>
			<ArrowLeft class="size-3.5 shrink-0" aria-hidden="true" />
			<span class="min-w-0 truncate">{[exposureMap.cameFrom, ...beside].join(' · ')}</span>
		</span>
	{/if}
	{#each node.cameFrom ? [] : node.facts as { text, mono } (text)}
		<span class={[line, 'text-text-3', mono ? 'font-mono text-12' : 'text-13']}>{text}</span>
	{/each}
{/snippet}

{#snippet body()}
	{@render circle()}
	<span
		class={['absolute right-0 flex flex-col', mid && 'left-0 items-center text-center']}
		style:left
		style:top={px(middle.y + (under ? CENTRE_RING + 4 : -22))}
	>
		{@render words()}
	</span>
{/snippet}

<div class="relative size-full">
	{#if isStop(node)}
		<button
			type="button"
			class="relative block size-full cursor-pointer rounded-sm text-left transition-none"
			aria-label={node.label}
			aria-current={selected ? 'true' : undefined}
			aria-busy={busy || undefined}
			onfocus={({ currentTarget }) => focus(node.id, currentTarget.matches(':focus-visible'))}
			onclick={() => activate(node.id)}
			onpointerenter={() => hover(node.id)}
			onpointerleave={() => hover(undefined)}
			data-map-node={node.id}
			data-tier={node.tier}
		>
			{@render body()}
		</button>
	{:else}
		{@render body()}
	{/if}
	<!-- Beside the button, whose accessible name says them in words: its visible label is the name alone. -->
	<span
		class={[
			'pointer-events-none absolute right-0 flex flex-col',
			mid && 'left-0 items-center text-center'
		]}
		style:left
		style:top={px(middle.y + (under ? CENTRE_RING + 22 : 4))}
		aria-hidden="true"
		data-map-facts={node.id}
	>
		{@render facts()}
	</span>
</div>
