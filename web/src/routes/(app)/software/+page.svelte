<!-- Software (FR18, UX-DR25, UX-DR29): the error bands, the Checking band, the gap rows, the paged list and Add software; the selected software's tabs. -->
<script lang="ts">
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { createMutation, createQuery, useQueryClient } from '@tanstack/svelte-query';
	import { useRegistry } from '$lib/command/registry';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import CheckingBand from '$lib/design/CheckingBand.svelte';
	import Loaded from '$lib/design/Loaded.svelte';
	import Pager from '$lib/design/Pager.svelte';
	import { keepPage } from '$lib/design/pager';
	import Surface from '$lib/design/Surface.svelte';
	import ExportRow from '$lib/exports/ExportRow.svelte';
	import { shell } from '$lib/messages/catalogue';
	import { software } from '$lib/messages/software';
	import Gaps from '$lib/posture/Gaps.svelte';
	import {
		POLL_MS,
		checkingBand,
		loadPosture,
		pollInterval,
		postureKey
	} from '$lib/posture/posture';
	import { readingLicences } from '$lib/software/licences';
	import {
		PAGE_SIZE,
		artifactKey,
		artifactsKey,
		bandConnectionsKey,
		canCheck,
		checkArtifact,
		failingConnections,
		isNotFound,
		loadArtifact,
		loadArtifacts,
		loadBandConnections,
		pendingFor,
		selectedId,
		stepping,
		title
	} from '$lib/software/software';
	import RegistryBand from './RegistryBand.svelte';
	import SoftwareList from './SoftwareList.svelte';
	import SoftwareTabs from './SoftwareTabs.svelte';

	let { data } = $props();

	const queryClient = useQueryClient();
	const registry = useRegistry();
	const admin = $derived(data.user?.role === 'admin');
	const analyst = $derived(canCheck(data.user?.role));

	const posture = createQuery(() => ({
		queryKey: postureKey,
		queryFn: () => loadPosture(globalThis.fetch),
		refetchInterval: (query) => pollInterval(query.state.data)
	}));
	let cursor = $state<string | undefined>();
	const checking = $derived.by(() => {
		if (!posture.data) return false;
		const { provenance, checking } = posture.data;
		return provenance.coverage.waiting > 0 || checking.reevaluating !== undefined;
	});
	// The list polls while checking or while a row shows a step (Check again); licences alone change no row until one fails.
	const artifacts = createQuery(() => ({
		queryKey: artifactsKey(cursor),
		queryFn: () => loadArtifacts(globalThis.fetch, cursor),
		placeholderData: keepPage(artifactsKey().slice(0, -1)),
		refetchInterval: (query) =>
			checking || stepping(query.state.data?.items ?? []) ? POLL_MS : false
	}));
	const band = createQuery(() => ({
		queryKey: bandConnectionsKey,
		queryFn: () => loadBandConnections(globalThis.fetch),
		refetchInterval: (query) => (failingConnections(query.state.data).length > 0 ? POLL_MS : false)
	}));
	const failing = $derived(failingConnections(band.data));
	// The `?software=` that answered 404: the detail falls back to the first row.
	let gone = $state<string | null>(null);
	const selected = $derived(
		artifacts.data ? selectedId(artifacts.data.items, data.software, gone) : undefined
	);
	const detail = createQuery(() => ({
		queryKey: artifactKey(selected ?? ''),
		queryFn: () => loadArtifact(globalThis.fetch, selected ?? ''),
		enabled: selected !== undefined,
		refetchInterval: (query) => {
			const read = query.state.data;
			return read && (read.step || readingLicences(read)) ? POLL_MS : false;
		}
	}));
	$effect(() => {
		if (data.software && selected === data.software && isNotFound(detail.error)) {
			gone = data.software;
		}
	});
	const shown = $derived(detail.data?.id === selected ? detail.data : undefined);

	// A finished check, or licences just read, change what the detail's tabs show.
	let lastStep: { id: string; step: boolean } | undefined;
	$effect(() => {
		if (!shown) return;
		const step = shown.step !== undefined || readingLicences(shown);
		if (lastStep?.id === shown.id && lastStep.step && !step) {
			const id = shown.id;
			void queryClient.invalidateQueries({
				predicate: ({ queryKey }) =>
					queryKey[0] === 'artifact' && queryKey[1] === id && queryKey.length > 2
			});
		}
		lastStep = { id: shown.id, step };
	});

	const check = createMutation(() => ({
		mutationFn: checkArtifact,
		onSuccess: (_: void, id: string) =>
			Promise.all([
				queryClient.invalidateQueries({ queryKey: artifactKey(id) }),
				queryClient.invalidateQueries({ queryKey: ['artifacts'] })
			])
	}));
	// Check again in the palette for the selected software, analyst and up (DW-62).
	$effect(() => {
		const row = shown;
		if (!row || !registry) return;
		return registry.register([
			{
				id: 'software.check-again',
				label: software.checkAgainFor(title(row)),
				group: 'software',
				keywords: [software.checkAgain, row.name],
				role: 'analyst',
				run: () => {
					if (!pendingFor(check, row.id)) check.mutate(row.id);
				}
			}
		]);
	});

	// The counts are fleet-wide, so every page reads the same summary.
	const summary = $derived.by(() => {
		if (!artifacts.data) return undefined;
		const { page, deployment } = artifacts.data;
		return deployment && page.total > 0
			? software.summaryDeployed(page.total, deployment.deployed, deployment.not_deployed)
			: software.summary(page.total);
	});
	// Any cluster agent has reported: software that cannot run reads Not deployed, not unknown.
	const reported = $derived(artifacts.data?.deployment !== undefined);
	// Ages in the detail count from when it was read.
	const now = $derived(detail.dataUpdatedAt || Date.now());
	const addClass = $derived(
		failing.length > 0
			? 'border-b border-chip-hover bg-chip text-text hover:bg-chip-hover'
			: 'bg-primary text-primary-foreground hover:bg-lime-hover'
	);
</script>

<Surface
	title={shell.software}
	{summary}
	open={Boolean(data.software)}
	current={data.software && shown ? title(shown) : undefined}
>
	{#snippet list()}
		{#each failing as connection, at (connection.id)}
			<!-- One lime action per view: only the first band's Try again. -->
			<RegistryBand {connection} canRetry={analyst} lime={at === 0} />
		{/each}
		<Loaded query={posture}>
			{#snippet skeleton()}
				<div class="px-list-gutter pb-6"><Skeleton class="h-12 w-full" /></div>
			{/snippet}
			{#snippet children(loaded)}
				{#if loaded.checking.active}
					<CheckingBand {...checkingBand(loaded)} />
				{/if}
				<Gaps posture={loaded} here="software" />
			{/snippet}
		</Loaded>
		<Loaded query={artifacts}>
			{#snippet skeleton()}
				<div class="flex flex-col gap-3 px-list-gutter py-6">
					<Skeleton class="h-12 w-full" />
					<Skeleton class="h-12 w-full" />
				</div>
			{/snippet}
			{#snippet children(loaded)}
				{#if loaded.page.total > 0 && (posture.data?.provenance.coverage.scanned ?? 0) > 0}
					<div class="px-list-gutter pb-6">
						<ExportRow of={{ view: 'software' }} show={() => goto(resolve('/software'))} />
					</div>
				{/if}
				<SoftwareList
					rows={loaded.items}
					selectedId={selected}
					{failing}
					deployment={loaded.deployment}
				/>
				<Pager
					total={loaded.page.total}
					shown={loaded.items.length}
					pageSize={PAGE_SIZE}
					next={loaded.page.next_cursor}
					bind:cursor
				/>
			{/snippet}
		</Loaded>
		{#if admin}
			<div class="px-list-gutter py-6">
				<!-- Open item 18: software comes from connections, which only an admin adds. -->
				<a
					href={resolve('/settings/connections')}
					class="inline-flex rounded-sm px-4 py-2 font-medium {addClass}"
					data-add-software
				>
					{software.addSoftware}
				</a>
			</div>
		{/if}
	{/snippet}
	{#if shown}
		<SoftwareTabs
			detail={shown}
			tab={data.tab}
			{now}
			{reported}
			reviewer={analyst}
			check={analyst ? check : undefined}
		/>
	{:else if selected}
		<div class="flex flex-col gap-3 px-detail-cell-x pt-6" aria-busy="true">
			<Skeleton class="h-5 w-48" />
			<Skeleton class="h-24 w-full" />
		</div>
	{/if}
</Surface>
