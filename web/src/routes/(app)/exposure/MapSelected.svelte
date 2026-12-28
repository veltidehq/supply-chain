<!-- "Selected on the map" in the title of an inspector (UX-DR23), with the lime dot of the selected node. -->
<script lang="ts">
	import { exposureMap } from '$lib/messages/exposure-map';
</script>

<span
	class="ml-auto inline-flex shrink-0 items-center gap-2 text-13 font-normal text-text-2"
	data-map-selected
>
	<svg class="size-3" viewBox="0 0 12 12" aria-hidden="true">
		<circle cx="6" cy="6" r="4.5" stroke-width="1.5" class="fill-lime stroke-forest" />
	</svg>
	{exposureMap.selectedOnMap}
</span>
