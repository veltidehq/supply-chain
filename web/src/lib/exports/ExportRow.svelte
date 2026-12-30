<!-- The Export row (EXPERIENCE Reports → Exports, Stories 6.5, 6.10): the format, a grey Export and, for an answer, its audit report on A4 or US Letter. The server makes and keeps the file, then the browser saves it; a failure stays in the row, also when the view changed meanwhile. Every role sees it. -->
<script lang="ts">
	import { createMutation, useQueryClient } from '@tanstack/svelte-query';
	import { tick, untrack } from 'svelte';
	import { useRegistry } from '$lib/command/registry';
	import InlineError from '$lib/design/InlineError.svelte';
	import Segmented from '$lib/design/Segmented.svelte';
	import { exporting as words, FORMAT_WORDS, PAPER_WORDS } from '$lib/messages/exports';
	import {
		download,
		exportHref,
		FORMATS,
		makeExport,
		NotDownloaded,
		NotMade,
		PAPERS,
		type Export,
		type ExportInput,
		type ExportOf,
		type Format,
		type Paper
	} from './exports';

	let {
		of,
		question,
		report = false,
		askAgain,
		show
	}: {
		/** Absent while there is nothing complete to export: the row draws nothing, and keeps its export. */
		of?: ExportOf;
		/** What the view answers: nothing that the row says goes over to another question. */
		question?: string;
		/** The view has an audit report too: an answer. */
		report?: boolean;
		/** Asks the question again, whose answer is too old to export. */
		askAgain?: () => void;
		/** Brings the row into view where another part of the page hides it. */
		show?: () => Promise<unknown>;
	} = $props();

	type Job = { of: ExportOf; input: ExportInput; kept?: Export };

	let format = $state<Format>(FORMATS[0]);
	let paper = $state<Paper>(PAPERS[0]);
	/** A line in place of the result, until the next export. */
	let note = $state<string>();
	/** The export failed after the view had changed. */
	let late = $state(false);
	/** The export that the row tells about: one of another question ends without a word. */
	let current: Job | undefined;

	const uid = $props.id();
	const queryClient = useQueryClient();
	const registry = useRegistry();
	let block = $state<HTMLElement>();

	/** Also after a failure: an export without an answer can be stored. */
	function refresh() {
		void queryClient.invalidateQueries({ queryKey: ['exports'] });
		void queryClient.invalidateQueries({ queryKey: ['evidence', 'entries'] });
	}

	const job = createMutation(() => ({
		async mutationFn({ input, kept }: Job) {
			const stored = kept ?? (await makeExport(globalThis.fetch, input).finally(refresh));
			await download(globalThis.fetch, stored, words.notDownloaded);
			return stored;
		},
		onError(error: Error, failing: Job) {
			if (failing !== current) return;
			late = !isAbout(failing);
			if (!isTooOld(error)) return;
			// The page can have a newer answer by now, or be asking for it.
			const here = of?.query_id === failing.of.query_id;
			note = here ? words.tooOld : words.tooOldNewer;
			if (here) askAgain?.();
		}
	}));
	const isTooOld = (error: Error): boolean =>
		askAgain !== undefined && error instanceof NotMade && error.gone;
	const running = $derived(job.isPending ? job.variables?.input.format : undefined);
	const about = $derived(JSON.stringify(of));
	const isAbout = (one?: Job): boolean => JSON.stringify(one?.of) === about;
	// What an export says is not about another answer or other filters; only a late failure says so and stays.
	const mine = $derived(isAbout(job.variables));
	const failed = $derived((mine || late) && job.error && !isTooOld(job.error) ? job.error : null);
	const failure = $derived(failed && (mine ? failed.message : words.before(failed.message)));

	$effect(() => {
		void about;
		untrack(() => {
			if (!job.isPending && !(late && job.isError)) job.reset();
		});
	});
	$effect(() => {
		void question;
		untrack(() => {
			current = undefined;
			late = false;
			note = undefined;
			// One that still runs goes on without the row.
			job.reset();
		});
	});
	// NOTE: only a scroll, as for the VEX export: a failure can come late.
	$effect(() => {
		if (failed) block?.scrollIntoView({ block: 'nearest' });
	});

	function make(next: Job) {
		current = next;
		late = false;
		note = undefined;
		job.mutate(next);
	}

	function start(chosen: ExportInput['format']) {
		if (job.isPending || !of) return;
		make({ of, input: { ...of, format: chosen, ...(chosen === 'pdf' ? { paper } : {}) } });
	}

	function retry() {
		const { error, variables } = job;
		if (!variables) return;
		// Try again goes away while the export runs, so the focus moves to what stays.
		const again = variables.input.format === 'pdf' ? 'report' : 'export';
		block?.querySelector<HTMLElement>(`[data-start="${again}"]`)?.focus();
		make({ ...variables, kept: error instanceof NotDownloaded ? error.made : undefined });
	}

	function choose(next: Format) {
		format = next;
		if (!job.isPending) job.reset();
	}

	/** A key or the palette can start an export while the row is hidden, and what becomes of it must be seen. */
	async function reveal() {
		if (block && !block.checkVisibility()) await show?.();
		await tick();
		block?.scrollIntoView({ block: 'nearest' });
	}
	const run = (begin: () => void) => () => {
		if (job.isPending) return;
		begin();
		void reveal();
	};
	const drawn = $derived(of !== undefined);
	$effect(() => {
		if (!registry || !drawn) return;
		const actions = FORMATS.map((option) => ({
			// The key `x` runs `view.export`: the chosen format.
			id: option === format ? 'view.export' : `view.export-${option}`,
			label: words.action(FORMAT_WORDS[option]),
			group: 'actions' as const,
			run: run(() => {
				choose(option);
				start(option);
			})
		}));
		const pdf = {
			id: 'view.export-report',
			label: words.report,
			group: 'actions' as const,
			run: run(() => start('pdf'))
		};
		return registry.register(report ? [...actions, pdf] : actions);
	});

	const button =
		'inline-flex min-h-button-height items-center rounded-sm border-b border-chip-hover bg-chip px-4 text-left text-15 font-medium text-text hover:bg-chip-hover';
</script>

{#if of}
	<section
		bind:this={block}
		aria-labelledby="export-{uid}"
		aria-busy={job.isPending}
		class="flex flex-col gap-3"
		data-export-row
	>
		<h2 id="export-{uid}" class="sr-only">{words.title}</h2>
		<div class="flex flex-wrap items-center gap-x-6 gap-y-3">
			<div class="flex flex-wrap items-center gap-3">
				<Segmented
					label={words.format}
					options={FORMATS.map((option) => ({
						label: FORMAT_WORDS[option],
						pressed: option === format,
						choose: () => choose(option)
					}))}
				/>
				<button type="button" class={button} onclick={() => start(format)} data-start="export">
					{running && running !== 'pdf' ? words.running : words.export}
				</button>
			</div>
			{#if report}
				<div class="flex flex-wrap items-center gap-3">
					<Segmented
						label={words.paper}
						options={PAPERS.map((option) => ({
							label: PAPER_WORDS[option],
							pressed: option === paper,
							choose: () => (paper = option)
						}))}
					/>
					<button type="button" class={button} onclick={() => start('pdf')} data-start="report">
						{running === 'pdf' ? words.running : words.report}
					</button>
				</div>
			{/if}
		</div>
		<!-- There before its words, so that they are read out. -->
		<p class="text-14 text-text-2 empty:hidden" aria-live="polite" data-export-result>
			{#if mine && job.data}
				{words.done(job.data.rows)}
				<!-- eslint-disable svelte/no-navigation-without-resolve -- `exportHref` resolves the path -->
				<a
					href={exportHref(job.data.id)}
					class="font-medium text-forest-ink underline underline-offset-2"
				>
					{words.kept}
				</a>
				<!-- eslint-enable svelte/no-navigation-without-resolve -->
			{:else if note && !job.isPending && !failed}{note}{/if}
		</p>
		{#if failure}
			<InlineError message={failure} onRetry={retry} />
		{/if}
	</section>
{/if}
