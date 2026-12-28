<!-- Gives the Exposure map the one call that also moves the drag state of Svelte Flow. -->
<script lang="ts">
	import { useSvelteFlow } from '@xyflow/svelte';
	import { onMount } from 'svelte';
	import type { Viewport } from '$lib/exposure/map-layout';

	let { ready }: { ready: (move: (view: Viewport) => void) => void } = $props();

	const { setViewport } = useSvelteFlow();
	onMount(() => {
		// In braces: Svelte would call a function that this returned when the map goes.
		ready((view) => void setViewport(view));
	});
</script>
