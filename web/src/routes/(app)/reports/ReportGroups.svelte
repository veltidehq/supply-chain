<!-- The groups of Reports as links with their counts, at the top of the list column (EXPERIENCE Reports). -->
<script lang="ts">
	import { createQuery } from '@tanstack/svelte-query';
	import { exportHref, exportsKey, loadExports } from '$lib/exports/exports';
	import { exported } from '$lib/messages/exports';
	import { number } from '$lib/messages/home';
	import { trail } from '$lib/messages/trail';
	import { trailHref } from '$lib/trail/filters';
	import { entriesKey, loadEntries } from '$lib/trail/trail';

	let { open }: { open: 'exports' | 'trail' } = $props();

	const exportsList = createQuery(() => ({
		queryKey: exportsKey(),
		queryFn: () => loadExports(globalThis.fetch)
	}));
	const entries = createQuery(() => ({
		queryKey: entriesKey({}),
		queryFn: () => loadEntries(globalThis.fetch, {})
	}));
	const groups = $derived([
		{
			id: 'exports',
			label: exported.title,
			href: exportHref(),
			count: exportsList.data?.page.total
		},
		{ id: 'trail', label: trail.title, href: trailHref({}), count: entries.data?.page.total }
	]);
</script>

<nav aria-label={exported.groups} class="mb-6 flex flex-wrap gap-1 px-list-gutter">
	{#each groups as group (group.id)}
		{@const current = group.id === open}
		<!-- eslint-disable svelte/no-navigation-without-resolve -- `exportHref` and `trailHref` resolve the path -->
		<a
			href={group.href}
			aria-current={current ? 'page' : undefined}
			class={[
				'inline-flex min-h-button-height-sm items-center gap-1.5 rounded-sm px-3 text-14 font-medium -outline-offset-2',
				current
					? 'bg-forest text-on-forest focus-visible:outline-lime dark:inset-ring dark:inset-ring-forest-2'
					: 'text-text-2 hover:bg-row-hover'
			]}
		>
			<!-- eslint-enable svelte/no-navigation-without-resolve -->
			{group.label}
			{#if group.count !== undefined}
				<span class={['font-normal', current ? 'text-sage' : 'text-text-3']}>
					{number(group.count)}
				</span>
			{/if}
		</a>
	{/each}
</nav>
