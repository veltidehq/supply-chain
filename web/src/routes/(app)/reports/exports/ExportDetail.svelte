<!-- The open export (EXPERIENCE Reports → Exports, Open item 15): Download, its file, who made it and from what, its fingerprint, what it does not cover and its entry in the audit trail. -->
<script lang="ts">
	import { createMutation, type CreateQueryResult } from '@tanstack/svelte-query';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import CopyButton from '$lib/design/CopyButton.svelte';
	import InlineError from '$lib/design/InlineError.svelte';
	import Loaded from '$lib/design/Loaded.svelte';
	import { download, sizeWords, viewHref, type Export } from '$lib/exports/exports';
	import { exported, FORMAT_WORDS, PAPER_WORDS, VIEW_WORDS } from '$lib/messages/exports';
	import { isNotFound } from '$lib/software/software';
	import { trailHref } from '$lib/trail/filters';
	import { zonedTimeWords } from '$lib/trail/trail';

	let { query }: { query: CreateQueryResult<Export, Error> } = $props();

	let button = $state<HTMLButtonElement>();
	const file = createMutation(() => ({
		mutationFn: (one: Export) => download(globalThis.fetch, one, exported.notDownloaded)
	}));
	// What a download says is about its own export only.
	const shown = $derived(file.variables?.id === query.data?.id);
	const busy = $derived(shown && file.isPending);

	function start(one: Export) {
		if (!busy) file.mutate(one);
	}
	function retry(one: Export) {
		// Try again goes away while the download runs, so the focus moves to what stays.
		button?.focus();
		start(one);
	}

	const fileWords = ({ format, paper, size, rows }: Export): string =>
		[FORMAT_WORDS[format], paper && PAPER_WORDS[paper], sizeWords(size), exported.rows(rows)]
			.filter(Boolean)
			.join(' · ');
	const link = 'font-medium text-forest-ink underline-offset-2 hover:underline';
	const cell = 'flex flex-col gap-5 px-detail-cell-x py-detail-cell-y';
</script>

{#snippet skeleton()}
	<div class={cell}>
		<Skeleton class="h-6 w-64 max-w-full" />
		<Skeleton class="h-32 w-full" />
	</div>
{/snippet}

{#if isNotFound(query.error) && !query.data}
	<p class={[cell, 'text-15 text-text-2']} data-export-gone>{exported.gone}</p>
{:else}
	<Loaded {query} {skeleton}>
		{#snippet children(one)}
			<!-- eslint-disable svelte/no-navigation-without-resolve -- `viewHref` and `trailHref` resolve the path -->
			<section aria-labelledby="export-title" class={cell} data-export-detail>
				<h2 id="export-title" class="text-24 font-semibold wrap-anywhere text-text">{one.title}</h2>
				<button
					type="button"
					bind:this={button}
					onclick={() => start(one)}
					class="inline-flex min-h-button-height w-fit items-center rounded-sm border-b border-chip-hover bg-chip px-4 font-medium text-text hover:bg-chip-hover"
				>
					{busy ? exported.downloading : exported.download}
				</button>
				{#if shown && file.error}
					<InlineError message={file.error.message} onRetry={() => retry(one)} />
				{/if}
				<dl
					class="grid grid-cols-1 gap-x-4 gap-y-3 text-15 sm:grid-cols-[8rem_minmax(0,1fr)] [&_dd]:wrap-anywhere [&_dd]:text-text [&_dt]:text-text-2"
				>
					<dt>{exported.file}</dt>
					<dd>{fileWords(one)}</dd>
					<dt>{exported.made}</dt>
					<dd>
						<time datetime={one.created_at}>
							{exported.madeBy(one.created_by, zonedTimeWords(one.created_at))}
						</time>
					</dd>
					{#if one.answered_at}
						<dt>{exported.answered}</dt>
						<dd><time datetime={one.answered_at}>{zonedTimeWords(one.answered_at)}</time></dd>
					{/if}
					<dt>{exported.fromTerm}</dt>
					<dd class="flex flex-col items-start gap-1">
						{VIEW_WORDS[one.view]}
						<a href={viewHref(one)} class={[link, 'text-14']}>{exported.openView}</a>
					</dd>
					<dt>{exported.fingerprint}</dt>
					<dd class="flex flex-wrap items-center gap-3">
						<span class="min-w-0 font-mono text-13" data-digest>{one.digest}</span>
						<CopyButton value={one.digest} label={exported.copyFingerprint} />
					</dd>
				</dl>
				<div class="flex flex-col gap-2 text-14 text-text-2" data-caveats>
					<h3 class="text-15 font-semibold text-text">{exported.notCovered}</h3>
					{#if one.caveats.length > 0}
						<ul class="flex max-w-[80ch] flex-col gap-1 wrap-anywhere">
							{#each one.caveats as caveat, at (at)}<li data-caveat>{caveat}</li>{/each}
						</ul>
					{:else}
						<p>{exported.noCaveats}</p>
					{/if}
				</div>
				<p class="flex flex-col items-start gap-1 text-14 text-text-2">
					<a href={trailHref({ subject: `export:${one.id}` }, one.entry_id)} class={link}>
						{exported.seeEntry}
					</a>
					{exported.neverEdited}
				</p>
			</section>
			<!-- eslint-enable svelte/no-navigation-without-resolve -->
		{/snippet}
	</Loaded>
{/if}
