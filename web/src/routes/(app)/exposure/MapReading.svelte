<!-- The Graph reading of an answer (UX-DR23): the rows that the roll-ups added, the map, and the inspector of the selected node. -->
<script lang="ts">
	import { useQueryClient } from '@tanstack/svelte-query';
	import { onDestroy, tick } from 'svelte';
	import { errorMessage } from '$lib/envelope';
	import {
		isDeployed,
		reported,
		sentences,
		unchecked,
		type SoftwareRow
	} from '$lib/exposure/answer';
	import { answerPageQuery, isBadCursor, isGone, type Answer } from '$lib/exposure/ask';
	import { findingRow, type FindingRow } from '$lib/exposure/fingerprint';
	import { ids, type Opens } from '$lib/exposure/map';
	import { merged, opened, type Rows } from '$lib/exposure/map-rows';
	import type { Drawing } from '$lib/exposure/map-state.svelte';
	import type { ExposureState } from '$lib/exposure/question';
	import { withoutFinding } from '$lib/exposure/software-map';
	import { statusAt } from '$lib/issues/issues';
	import { exposureMap } from '$lib/messages/exposure-map';
	import AnswerInspector from './AnswerInspector.svelte';
	import ExposureMap from './ExposureMap.svelte';
	import NodeInspector from './NodeInspector.svelte';

	let {
		answer,
		drawing,
		keep,
		row,
		finding,
		reviewer,
		now,
		select,
		again
	}: {
		/** The complete answer, on its first page. */
		answer: Answer;
		drawing: Drawing;
		/** Draws the rows that a roll-up read. */
		keep: (rows: Rows) => void;
		/** The selected software. */
		row?: SoftwareRow;
		/** The selected finding of a fingerprint. */
		finding?: FindingRow;
		reviewer: boolean;
		now: number;
		/** Ends when the URL has the selection. */
		select: (
			change: Partial<ExposureState>,
			of: { row?: SoftwareRow; finding?: FindingRow }
		) => Promise<void>;
		/** Asks the question again, when the answer is gone. */
		again: () => void;
	} = $props();

	const queryClient = useQueryClient();
	const { map, rows, centre, node, selectedId } = $derived(drawing);
	const all = $derived(
		!reported(answer) || rows.software.filter(isDeployed).length >= (answer.counts.deployed ?? 0)
	);
	const label = $derived(sentences(answer).join(' ').replaceAll('**', ''));

	const note = $derived.by(() => {
		if (!centre) {
			const waiting = unchecked(answer);
			return waiting > 0 ? exposureMap.notOnMap(waiting) : undefined;
		}
		const rest = withoutFinding(answer, centre);
		// Of software that is not checked, nobody knows that the others have none.
		return centre.software.state === 'checked' && rest > 0 && answer.packages.length > 0
			? exposureMap.grouped(answer.packages.length, rest)
			: undefined;
	});

	/** The selection that the URL does not have yet. */
	let wanted: string | undefined;
	async function choose(id: string) {
		if (id === (wanted ?? selectedId)) return;
		wanted = id;
		await selecting(id);
		if (wanted === id) wanted = undefined;
	}
	function selecting(id: string): Promise<void> {
		const subject = map.nodes.find((one) => one.id === id)?.subject;
		if (subject?.kind === 'software' && !centre)
			return select({ software: subject.row.software.id, node: undefined }, { row: subject.row });
		if (subject?.kind === 'vulnerability' && centre) {
			const found = subject.findings.map((one) =>
				findingRow(one, rows.claims[one.id] ?? [], centre)
			);
			// As Review does: the first that waits, else the first.
			const one = found.find(({ issue }) => statusAt(issue) === 'untriaged') ?? found[0];
			return select({ issue: one.issue.id, node: undefined }, { finding: one });
		}
		return select({ node: id, ...(subject?.kind === 'software' ? { issue: undefined } : {}) }, {});
	}

	let shown = $state<ReturnType<typeof ExposureMap>>();
	let opening = $state<Opens>();
	let failure = $state.raw<{ of: string; opens: Opens; error: unknown }>();
	const failed = $derived.by(() => {
		if (failure?.of !== answer.id) return undefined;
		const { opens, error } = failure;
		return {
			message: exposureMap.openFailed(errorMessage(error)),
			retry: () => void open(opens)
		};
	});

	let gone = false;
	onDestroy(() => (gone = true));

	/** Draws more of what a roll-up holds; the focus goes to the first node that came, unless the reader went on. */
	async function open(opens: Opens) {
		if (opening) return;
		const asked = answer;
		const { id } = asked;
		const from = document.activeElement;
		const tier = map.nodes.find((one) => one.id === ids.more(opens))?.tier;
		const before = new Set(map.nodes.map((one) => one.id));
		const places = map.nodes.filter(({ subject }) => subject.kind === 'place').length;
		failure = undefined;
		opening = opens;
		try {
			const more = await opened(
				asked,
				rows,
				opens,
				(page) => {
					const { queryKey, queryFn, staleTime } = answerPageQuery(id, page);
					return queryClient.fetchQuery({ queryKey, queryFn, staleTime });
				},
				places
			);
			// Another question or the Table can have come while it was read.
			if (gone || answer.id !== id) return;
			keep(merged(more, rows));
		} catch (error) {
			if (gone || answer.id !== id) return;
			if (isGone(error) || isBadCursor(error)) again();
			else failure = { of: id, opens, error };
			return;
		} finally {
			opening = undefined;
		}
		const here = document.activeElement;
		// Try again goes away with the failure, and leaves the focus on the page itself.
		const stayed = here === from || here === document.body;
		await tick();
		const first = map.nodes.find(
			(one) =>
				one.tier === tier &&
				!before.has(one.id) &&
				(opens !== 'not_deployed' || one.deployed !== true)
		);
		if (first && stayed && !gone) await shown?.focusNode(first.id);
	}
</script>

{#key answer.id}
	<ExposureMap
		bind:this={shown}
		{map}
		{label}
		{selectedId}
		{opening}
		{note}
		{failed}
		select={choose}
		{open}
	/>
{/key}
{#if node && node.subject.kind !== 'software'}
	<NodeInspector
		{node}
		rows={rows.software}
		{all}
		claims={rows.claims}
		partly={rows.issues.next
			? { read: rows.issues.read, total: answer.counts.findings }
			: undefined}
		centre={centre?.software.id}
		{reviewer}
		opening={opening !== undefined}
		{open}
	/>
{:else}
	<AnswerInspector {answer} {row} {finding} {reviewer} {now} marked />
{/if}
