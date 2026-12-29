<!-- The trail above a moved map (UX-DR24): Back, the questions before this one as links, the current one, and the keys. It stays above a table and above a question without an answer. -->
<script lang="ts">
	import ArrowLeft from '@lucide/svelte/icons/arrow-left';
	import ChevronRight from '@lucide/svelte/icons/chevron-right';
	import { createQuery } from '@tanstack/svelte-query';
	import Kbd from '$lib/design/Kbd.svelte';
	import type { Step } from '$lib/exposure/moves.svelte';
	import { keys } from '$lib/messages/catalogue';
	import { exposureMap } from '$lib/messages/exposure-map';
	import { loadPreferences, preferencesKey } from '$lib/theme/preferences';

	let {
		steps,
		current,
		username,
		moves
	}: {
		/** Oldest first; one at least. */
		steps: Step[];
		current: { name: string; version?: string };
		username?: string;
		/** The map is there, so `Enter` moves it. */
		moves: boolean;
	} = $props();

	const preferences = createQuery(() => ({
		queryKey: preferencesKey(username ?? ''),
		queryFn: () => loadPreferences(globalThis.fetch),
		enabled: username !== undefined
	}));
	/** Its key does nothing while the single-key shortcuts are off. */
	const singleKeys = $derived(preferences.data?.single_key_shortcuts === true);
	const chip =
		'inline-flex min-h-button-height-sm max-w-full items-center gap-1.5 rounded-sm border border-rule bg-canvas px-3 py-1 text-14 font-medium text-forest-ink hover:bg-chip';
</script>

{#snippet words({ name, version }: { name: string; version?: string })}
	<span class="min-w-0 wrap-anywhere">
		{name}
		{#if version}<span class="font-normal text-text-3">{version}</span>{/if}
	</span>
{/snippet}

<!-- eslint-disable svelte/no-navigation-without-resolve -- the page passes resolved paths with their query -->
<nav
	aria-label={exposureMap.trail}
	class="flex flex-wrap items-center gap-x-3.5 gap-y-2 border-b border-rule bg-paper px-7 py-3 text-15 text-text-2"
	data-map-trail
>
	<a
		href={steps.at(-1)?.href}
		class="inline-flex min-h-button-height-sm items-center gap-2 rounded-sm border-b border-chip-hover bg-chip pr-3 pl-2 text-14 font-medium text-text hover:bg-chip-hover"
		data-sveltekit-noscroll
		data-map-back
	>
		<ArrowLeft class="size-4" aria-hidden="true" />
		{exposureMap.back}
	</a>
	<ol class="flex min-w-0 flex-wrap items-center gap-x-1.5 gap-y-2">
		{#each steps as step, at (at)}
			<li class="inline-flex min-w-0 items-center gap-1.5">
				<a href={step.href} class={chip} data-sveltekit-noscroll>{@render words(step)}</a>
				<ChevronRight class="size-4 shrink-0 text-text-3" aria-hidden="true" />
			</li>
		{/each}
		<li aria-current="location" class="min-w-0 font-semibold text-text">
			{@render words(current)}
		</li>
	</ol>
	{#if moves || singleKeys}
		<p class="ml-auto inline-flex flex-wrap items-center gap-2 text-13 text-text-3" data-map-keys>
			{#if moves}<Kbd>{keys.caps.enter}</Kbd><span>{exposureMap.moveKey}</span>{/if}
			{#if singleKeys}<Kbd>{keys.caps.backspace}</Kbd><span>{exposureMap.back}</span>{/if}
		</p>
	{/if}
</nav>
<!-- eslint-enable svelte/no-navigation-without-resolve -->
