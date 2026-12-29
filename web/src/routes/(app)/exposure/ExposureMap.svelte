<!-- The Exposure map (UX-DR23, UX-DR34): Svelte Flow draws the nodes and the lines of a layout that is known before; the tier names stay above it. Its one motion is the ring of a centre that the reader moved to. -->
<script lang="ts">
	import '@xyflow/svelte/dist/base.css';
	import { SvelteFlow, ViewportPortal, type Edge, type Node, Position } from '@xyflow/svelte';
	import { onMount, tick, untrack } from 'svelte';
	import { isStop, pathOf, type ExposureMap, type Opens } from '$lib/exposure/map';
	import {
		CENTRE_RING,
		firstView,
		fit,
		layoutOf,
		MAP_WIDTH,
		neighbour,
		paneHeight,
		px,
		reveal,
		ZOOM,
		zoomBy,
		type Placed,
		type Viewport
	} from '$lib/exposure/map-layout';
	import { exposureMap } from '$lib/messages/exposure-map';
	import MapEdge from './MapEdge.svelte';
	import MapFooter from './MapFooter.svelte';
	import MapNode, { type NodeData } from './MapNode.svelte';
	import MapView from './MapView.svelte';

	let {
		map,
		label,
		selectedId,
		opening,
		note,
		failed,
		moved,
		select,
		activate,
		open
	}: {
		map: ExposureMap;
		/** What the answer says. */
		label: string;
		selectedId?: string;
		/** The roll-up that is being read. */
		opening?: Opens;
		note?: string;
		failed?: { message: string; retry: () => void };
		/** The reader moved to this map, so the ring of its centre comes in. */
		moved: boolean;
		select: (id: string) => void;
		/** A click or `Enter` on a node that is no roll-up. */
		activate: (id: string) => void;
		open: (opens: Opens) => void;
	} = $props();

	let measured = $state(0);
	let space = $state<HTMLElement>();
	// The size observer of the binding reports a frame later, and the map would jump to its zoom.
	onMount(() => {
		measured = space?.clientWidth ?? 0;
	});
	let windowHeight = $state(900);
	const width = $derived(measured || MAP_WIDTH);
	const layout = $derived(layoutOf(map, width, windowHeight));
	const pane = $derived({ width, height: paneHeight(layout, width, windowHeight) });
	const placedOf = (id: string | undefined) => layout.placed.find(({ node }) => node.id === id);
	let hovered = $state<string>();
	/** The pointer shows the path of a node; the selected one stays in the inspector. */
	const path = $derived(pathOf(map, placedOf(hovered) ? hovered : selectedId));
	const selected = $derived(placedOf(selectedId)?.node);

	let view = $state.raw<Viewport>(firstView(MAP_WIDTH));
	/** The reader moved the map or its zoom, so another width of the pane leaves it there. */
	let touched = false;
	/** The node that the pointer chose: the map stays where it is under the pointer. */
	let pointed: string | undefined;

	// NOTE: Svelte Flow 1.6.6 draws a bound viewport, but a drag then starts from its own older one.
	let moveFlow: ((next: Viewport) => void) | undefined;
	function move(next: Viewport) {
		if (next === view) return;
		view = next;
		moveFlow?.(next);
	}
	const show = (one: Placed | undefined, from = view) => move(one ? reveal(from, one, pane) : from);
	$effect(() => {
		if (!measured) return;
		const first = firstView(measured);
		untrack(() => {
			if (touched) return;
			show(placedOf(selectedId), first);
		});
	});
	$effect(() => {
		const id = selectedId;
		untrack(() => {
			if (measured && id !== pointed) show(placedOf(id));
			pointed = undefined;
		});
	});

	function focused(id: string, keyboard: boolean) {
		if (keyboard) show(placedOf(id));
		else if (id !== selectedId) pointed = id;
		select(id);
	}
	function activated(id: string) {
		const subject = placedOf(id)?.node.subject;
		if (subject?.kind === 'more') return open(subject.opens);
		if (subject?.kind === 'rest') return open('rest');
		if (id !== selectedId) pointed = id;
		activate(id);
	}

	// The ring comes in one time, and the reader can go on before the map is drawn again.
	const arrived = untrack(() => moved);
	let frame = $state<HTMLElement>();
	/** Shows the node, then gives it the focus, which selects it. */
	export async function focusNode(id: string) {
		show(placedOf(id));
		await tick();
		frame?.querySelector<HTMLElement>(`[data-map-node="${CSS.escape(id)}"]`)?.focus();
	}

	const zoom = (closer: boolean) => {
		touched = true;
		move(zoomBy(view, closer ? ZOOM.step : 1 / ZOOM.step, pane));
	};
	function whole() {
		touched = true;
		move(fit(layout, pane));
	}
	function keydown(event: KeyboardEvent) {
		if (event.metaKey || event.ctrlKey || event.altKey) return;
		const { target, key } = event;
		const id =
			target instanceof Element
				? target.closest<HTMLElement>('[data-map-node]')?.dataset.mapNode
				: undefined;
		if (id === undefined) return;
		if (key === '+' || key === '=') zoom(true);
		else if (key === '-' || key === '_' || key === '−') zoom(false);
		else if (/^Arrow/.test(key)) {
			const to = neighbour(layout, map, id, key);
			if (to) void focusNode(to);
		} else return;
		event.preventDefault();
	}

	/** The library names each node and line in English; a line says nothing that a node does not. */
	const quiet = { 'aria-roledescription': undefined };
	const silent = { ...quiet, 'aria-label': undefined, 'aria-hidden': 'true' } as const;
	const nodes = $derived(
		layout.placed.map((placed): Node => {
			const { node, x, y, cx, cy } = placed;
			const reach = node.centre ? CENTRE_RING : 0;
			const handle = { y: cy - y, width: 0, height: 0 };
			return {
				id: node.id,
				type: 'exposure',
				position: { x, y },
				width: placed.width,
				height: placed.height,
				handles: [
					{ ...handle, type: 'target', position: Position.Left, x: cx - x - reach },
					{ ...handle, type: 'source', position: Position.Right, x: cx - x + reach }
				],
				domAttributes: quiet,
				data: {
					placed,
					selected: node.id === selectedId,
					busy:
						(node.subject.kind === 'more' && node.subject.opens === opening) ||
						(node.subject.kind === 'rest' && opening === 'rest'),
					moved: arrived,
					hover: (id) => (hovered = id),
					focus: focused,
					activate: activated
				} satisfies NodeData
			};
		})
	);
	const over = ({ id, data }: Edge) => (path.has(id) ? 2 : data?.dashed ? 0 : 1);
	const edges = $derived(
		map.edges
			.map(({ id, from, to, dashed }): Edge => ({
				id,
				source: from,
				target: to,
				type: 'exposure',
				ariaRole: 'presentation',
				domAttributes: silent,
				data: { dashed, selected: path.has(id) }
			}))
			// Dashed lines are drawn first and the selected path last, where lines share a level.
			.sort((a, b) => over(a) - over(b))
	);
</script>

<svelte:window bind:innerHeight={windowHeight} />

<div bind:this={frame} class="min-w-0" data-exposure-map>
	<div
		class="relative h-10 overflow-hidden border-b border-rule text-12 text-text-3"
		data-map-tiers
	>
		{#each map.tiers as { tier, label: words, centre } (tier)}
			{@const x = (layout.columns[tier] ?? 0) * view.zoom + view.x}
			<p
				class={[
					'absolute top-2.5 whitespace-nowrap',
					centre ? 'max-w-32 -translate-x-1/2 truncate font-semibold text-text' : 'font-medium'
				]}
				style:left={px(centre ? x : x - 8 * view.zoom)}
				data-map-tier={tier}
			>
				{words}
			</p>
		{/each}
	</div>
	<div
		bind:this={space}
		bind:clientWidth={measured}
		style:height={px(pane.height)}
		class="relative"
		data-map-pane
	>
		<SvelteFlow
			{nodes}
			{edges}
			bind:viewport={view}
			nodeTypes={{ exposure: MapNode }}
			edgeTypes={{ exposure: MapEdge }}
			aria-label={exposureMap.label(
				label,
				selected && isStop(selected) ? selected.label : undefined,
				map.nodes.find(({ id }) => id === map.cameFrom)?.name
			)}
			onkeydown={keydown}
			onmovestart={(event) => {
				if (event) touched = true;
			}}
			minZoom={Math.min(ZOOM.min, fit(layout, pane).zoom)}
			maxZoom={ZOOM.max}
			nodesDraggable={false}
			nodesConnectable={false}
			nodesFocusable={false}
			edgesFocusable={false}
			elementsSelectable={false}
			disableKeyboardA11y
			autoPanOnNodeFocus={false}
			zoomOnScroll={false}
			zoomOnDoubleClick={false}
			preventScrolling={false}
			selectionKey={null}
			multiSelectionKey={null}
			deleteKey={null}
			panActivationKey={null}
			zoomActivationKey={null}
			proOptions={{ hideAttribution: true }}
		>
			<MapView ready={(by) => (moveFlow = by)} />
			{#if layout.rule !== undefined}
				{@const from = (layout.columns.software ?? 0) - 8}
				<ViewportPortal target="back">
					<p
						class="pointer-events-none absolute flex -translate-y-full justify-end border-b border-dashed border-rule pr-3 pb-0.5 text-12 font-medium text-text-3"
						style:left={px(from)}
						style:top={px(layout.rule)}
						style:width={px(layout.width - from)}
						data-map-rule
					>
						{exposureMap.notDeployed}
					</p>
				</ViewportPortal>
			{/if}
		</SvelteFlow>
	</div>
	<MapFooter {map} {note} {failed} {zoom} fit={whole} />
</div>
