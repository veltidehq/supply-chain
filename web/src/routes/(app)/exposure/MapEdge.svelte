<!-- A line of the Exposure map (UX-DR23): solid where software is deployed, dashed where it is not, and heavier on the selected path. -->
<script lang="ts">
	import type { EdgeProps } from '@xyflow/svelte';
	import { edgePath } from '$lib/exposure/map-layout';

	let { sourceX, sourceY, targetX, targetY, data }: EdgeProps = $props();

	const dashed = $derived(data?.dashed === true);
	const selected = $derived(data?.selected === true);
</script>

<path
	d={edgePath({ x: sourceX, y: sourceY }, { x: targetX, y: targetY })}
	fill="none"
	stroke-width={selected ? 2.4 : 1.2}
	stroke-dasharray={dashed ? (selected ? '6 5' : '3 4') : undefined}
	class={selected ? 'stroke-forest-ink' : dashed ? 'stroke-slate-dot' : 'stroke-forest-2'}
	data-map-edge={dashed ? 'dashed' : 'solid'}
	data-selected={selected || undefined}
/>
