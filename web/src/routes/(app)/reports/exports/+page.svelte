<!-- Reports → Exports (FR19, D3; Story 6.5): every stored export, the newest first, and the open one. It only reads: no export can be edited or removed. -->
<script lang="ts">
	import { createQuery } from '@tanstack/svelte-query';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import Loaded from '$lib/design/Loaded.svelte';
	import Pager from '$lib/design/Pager.svelte';
	import { keepPage } from '$lib/design/pager';
	import Surface from '$lib/design/Surface.svelte';
	import {
		exportHref,
		exportKey,
		exportsKey,
		loadExport,
		loadExports,
		PAGE_SIZE,
		rowLine
	} from '$lib/exports/exports';
	import { shell } from '$lib/messages/catalogue';
	import { exported } from '$lib/messages/exports';
	import { trail } from '$lib/messages/trail';
	import ReportGroups from '../ReportGroups.svelte';
	import ExportDetail from './ExportDetail.svelte';

	let { data } = $props();

	let cursor = $state<string | undefined>();
	const stored = createQuery(() => ({
		queryKey: exportsKey(cursor),
		queryFn: () => loadExports(globalThis.fetch, cursor),
		placeholderData: keepPage(exportsKey().slice(0, -1))
	}));
	const id = $derived(data.open);
	const one = createQuery(() => ({
		queryKey: exportKey(id ?? ''),
		queryFn: () => loadExport(globalThis.fetch, id ?? ''),
		enabled: id !== null,
		// An export never changes.
		staleTime: Infinity
	}));
</script>

{#snippet skeleton()}
	<div class="flex flex-col gap-3 px-list-gutter py-6">
		<Skeleton class="h-12 w-full" />
		<Skeleton class="h-12 w-full" />
	</div>
{/snippet}

<Surface
	title={shell.reports}
	summary={trail.reportsSummary}
	width="w-list-width-reports"
	open={id !== null}
	current={id === null ? undefined : one.data?.title}
	stacked
>
	{#snippet list()}
		<ReportGroups open="exports" />
		<h2 class="sr-only">{exported.title}</h2>
		<Loaded query={stored} {skeleton}>
			{#snippet children(page)}
				{#if page.page.total === 0}
					<p class="border-t border-rule px-list-gutter py-6 text-14 text-text-2" data-no-exports>
						{exported.none}
					</p>
				{:else}
					<div data-export-list>
						{#each page.items as row (row.id)}
							{@const current = row.id === id}
							<!-- eslint-disable svelte/no-navigation-without-resolve -- `exportHref` resolves the path -->
							<a
								href={exportHref(row.id)}
								data-sveltekit-noscroll
								data-sveltekit-keepfocus
								aria-current={current ? 'true' : undefined}
								class={[
									'flex flex-col gap-1 border-t px-list-gutter py-row-y wrap-anywhere -outline-offset-2',
									current
										? 'border-forest bg-forest text-on-forest focus-visible:outline-lime'
										: 'border-rule hover:bg-row-hover'
								]}
								data-export
							>
								<!-- eslint-enable svelte/no-navigation-without-resolve -->
								<span class={['text-15 font-semibold', current ? 'text-on-forest' : 'text-text']}>
									{row.title}
								</span>
								<span class={['text-14', current ? 'text-sage' : 'text-text-2']}>
									{rowLine(row)}
								</span>
							</a>
						{/each}
					</div>
					<Pager
						total={page.page.total}
						shown={page.items.length}
						pageSize={PAGE_SIZE}
						next={page.page.next_cursor}
						bind:cursor
					/>
					<p class="px-list-gutter py-6 text-13 text-text-3">{exported.kept}</p>
				{/if}
			{/snippet}
		</Loaded>
	{/snippet}
	{#if id !== null}
		<ExportDetail query={one} />
	{/if}
</Surface>
