// The rows of an answer that the page of Exposure lists, and the selected one (EXPERIENCE Exposure): a row that the URL names is read also when it is on another page than the first.
import { createQuery, useQueryClient } from '@tanstack/svelte-query';
import { untrack } from 'svelte';
import type { SoftwareRow } from './answer';
import { answerPageQuery, askAgain, isGone, type Answer, type Order } from './ask';
import { formIn, isLater, namesFinding, namesSoftware } from './centre';
import { findingRow, findingRows, firstToReview, type FindingRow } from './fingerprint';
import { listPages } from './list-pages.svelte';
import { ids } from './map';
import type { Asked } from './drawing';
import type { ExposureState } from './question';

export type Kept = { row?: SoftwareRow; finding?: FindingRow };
type Input = {
	url: ExposureState;
	/** The answer that shows; `complete` once it does not grow any more. */
	answer?: Answer;
	complete: boolean;
};

export function answerRows(input: () => Input) {
	const queryClient = useQueryClient();
	const { url, answer, complete } = $derived(input());
	const table = $derived(url.view === 'table');
	const digest = $derived(answer?.query.kind === 'digest');

	// The order belongs to the question; the page to one order of one answer.
	let sorted = $state.raw<{ q: string; order: Order }>();
	const order = $derived(table && sorted?.q === url.q ? sorted.order : undefined);
	const list = listPages(() => ({
		q: url.q,
		answer,
		complete,
		list: digest ? 'findings' : 'software',
		order
	}));
	const paged = $derived(list.paged);

	// What was selected stays known, by its ID: it can be on another page than this one.
	let kept = $state.raw<{ of?: string; rows: Record<string, Kept> }>({ rows: {} });
	const known = $derived(kept.of === answer?.id ? Object.values(kept.rows) : []);
	function keep(id: string, one: Kept) {
		const before = untrack(() => (kept.of === answer?.id ? kept.rows : {}));
		if (answer) kept = { of: answer.id, rows: { ...before, [id]: one } };
	}

	// The link to a step names its node by the form, the reader's own selection by the ID.
	const form = $derived(url.node === undefined ? undefined : formIn(url.node)?.kind);
	const asksRow = $derived(!digest && (form === 'software' || Boolean(url.software)));
	const isRow = (row: SoftwareRow) =>
		form === 'software' ? namesSoftware(url.node ?? '', row) : row.software.id === url.software;
	const asksFinding = $derived(digest && (form === 'vulnerability' || Boolean(url.issue)));
	const isFinding = ({ issue }: FindingRow) =>
		form === 'vulnerability' ? namesFinding(url.node ?? '', issue) : issue.id === url.issue;

	const centre = $derived(answer?.software.items[0]);
	const software = $derived(paged?.software.items ?? []);
	const findings = $derived(digest && paged ? findingRows(paged, centre) : []);
	const rowHere = $derived(
		asksRow
			? [
					...software,
					...(answer?.software.items ?? []),
					...known.flatMap((one) => one.row ?? [])
				].find(isRow)
			: undefined
	);
	const findingHere = $derived(
		asksFinding
			? (firstToReview(findings.filter(isFinding)) ??
					firstToReview(known.flatMap((one) => one.finding ?? []).filter(isFinding)))
			: undefined
	);
	$effect(() => {
		if (rowHere) keep(rowHere.software.id, { row: rowHere });
		if (findingHere) keep(findingHere.issue.id, { finding: findingHere });
	});

	/** What to ask the answer for: a selection that no page here has. */
	const select = $derived.by(() => {
		if (!complete || !answer) return undefined;
		const { software: rows, findings: issues } = answer;
		// The Table names the finding of the vulnerability too, which can be on another page than its first.
		if (table && !digest && url.node && form === 'vulnerability') {
			const { node, issue: id } = url;
			const here = issues.items.some(({ issue }) =>
				id === undefined ? ids.vulnerability(issue.vulnerability_id) === node : issue.id === id
			);
			if (here || !issues.page.next_cursor) return undefined;
			return id === undefined ? node : `finding:${id}`;
		}
		if (asksRow && !rowHere && rows.page.next_cursor)
			return form === 'software' ? url.node : `software:${url.software}`;
		if (asksFinding && !findingHere && issues.page.next_cursor)
			return form === 'vulnerability' ? url.node : `finding:${url.issue}`;
		if (!table && !digest && url.node && form && form !== 'software' && isLater(answer, url.node))
			return url.node;
		return undefined;
	});
	const picked = createQuery(() => answerPageQuery(answer?.id, { select }));
	const found = $derived(select === undefined ? undefined : picked.data);
	const row = $derived(rowHere ?? (asksRow ? found?.software.items[0] : undefined));
	const finding = $derived(
		findingHere ??
			(asksFinding && found
				? firstToReview(
						found.findings.items.map(({ issue, vendor_claims: claims }) =>
							findingRow(issue, claims, centre)
						)
					)
				: undefined)
	);

	/** The question before this one: its node can be on a later page too. */
	const stepText = $derived(url.from?.at(-1));
	const later = $derived(
		complete && answer && !table && stepText !== undefined && isLater(answer, stepText)
			? stepText
			: undefined
	);
	const step = createQuery(() => answerPageQuery(answer?.id, { select: later }));
	$effect(() => {
		if (isGone(picked.error) || isGone(step.error)) void askAgain(queryClient, url.q);
	});

	// The list shows the selection on its first page also when it is of a later one.
	const listed = $derived.by(() => {
		if (!row || list.pages.cursor || software.includes(row)) return software;
		if (software.some((one) => one.software.id === row.software.id)) return software;
		const at = row.places.length > 0 ? software.findIndex((one) => one.places.length === 0) : -1;
		return at < 0 || order ? [...software, row] : software.toSpliced(at, 0, row);
	});
	const listedFindings = $derived(
		!finding || list.pages.cursor || findings.some(({ issue }) => issue.id === finding.issue.id)
			? findings
			: [...findings, finding]
	);

	return {
		get order() {
			return order;
		},
		sort: (next: Order) => void (sorted = { q: url.q, order: next }),
		get busy() {
			return list.busy;
		},
		/** Why the page could not be read, and the call that reads it again. */
		get failure() {
			return list.failure;
		},
		get paged() {
			return paged;
		},
		get pages() {
			return list.pages;
		},
		turn: list.turn,
		get software() {
			return listed;
		},
		get findings() {
			return listedFindings;
		},
		/** What the URL names; absent when the answer does not have it. */
		get row() {
			return row;
		},
		get finding() {
			return finding;
		},
		get node(): Asked | undefined {
			return url.node === undefined ? undefined : { text: url.node, found };
		},
		get step(): Asked | undefined {
			if (stepText === undefined) return undefined;
			return { text: stepText, found: later === undefined ? undefined : step.data };
		},
		/** A map waits for these rows, so that nothing on it jumps. */
		get reading() {
			return (select !== undefined && picked.isLoading) || (later !== undefined && step.isLoading);
		},
		keep
	};
}

export type AnswerRows = ReturnType<typeof answerRows>;
