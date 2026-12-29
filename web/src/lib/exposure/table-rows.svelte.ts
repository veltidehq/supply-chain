// What the Table of a vulnerability or a package has under its software (EXPERIENCE "Table of a vulnerability and of a package"): the findings with pages of their own, the packages, and the selected row of them, which is the selected node of the map.
import { exposure } from '$lib/messages/exposure';
import { number } from '$lib/messages/home';
import { unchecked, type SoftwareRow } from './answer';
import { packageRuns } from './answer-map';
import type { Answer } from './ask';
import { formIn, namesPackage } from './centre';
import { draw, type Asked } from './drawing';
import { byGroup, findingRows, firstToReview, type FindingRow } from './fingerprint';
import { listPages } from './list-pages.svelte';
import { ids, packageKey, type AnswerPackage } from './map';
import { firstRows, withFinding } from './map-rows';
import type { ExposureState } from './question';

/** A row that `J` and `K` go to, with what its link changes in the URL. */
export type Stop = { id: string; to: Partial<ExposureState> };
type Input = {
	url: ExposureState;
	answer?: Answer;
	complete: boolean;
	/** The software of the page that shows. */
	software: SoftwareRow[];
	/** The node that the URL names, with its rows when they are on another page than the first. */
	node?: Asked;
	/** Those rows are still read. */
	reading: boolean;
	now: number;
};

/** The node is that of the map; the issue says which row of the vulnerability it is. */
export const toFinding = ({ issue }: FindingRow): Partial<ExposureState> => ({
	software: undefined,
	issue: issue.id,
	node: ids.vulnerability(issue.vulnerability_id)
});
export const toPackage = (one: AnswerPackage['package']): Partial<ExposureState> => ({
	software: undefined,
	issue: undefined,
	node: ids.package(one)
});

/** What a package says about its findings: a zero only when all software with it is known to be checked. */
export function packageFindings(
	answer: Answer,
	{ package: one, software, findings }: AnswerPackage
): string {
	if (findings > 0) return number(findings);
	const read = answer.software.items.filter((row) =>
		row.packages.some((other) => packageKey(other.package) === packageKey(one))
	);
	const checked = read.every((row) => row.software.state === 'checked');
	const all = read.length >= software || unchecked(answer) === 0;
	return checked && all ? exposure.noFindings : exposure.notKnownYet;
}

export function tableRows(input: () => Input) {
	const { url, answer, complete, software, node: named, reading, now } = $derived(input());
	/** The answer while its Table has these rows: the map of a place or a fingerprint has other ones. */
	const of = $derived(
		url.view === 'table' &&
			complete &&
			(answer?.query.kind === 'vulnerability' || answer?.query.kind === 'package') &&
			answer.software.items.length > 0
			? answer
			: undefined
	);
	const list = listPages(() => ({
		q: url.q,
		answer: of,
		complete: of !== undefined,
		list: 'findings'
	}));
	const onPage = $derived(list.paged ? findingRows(list.paged, undefined) : []);

	const asked = $derived(of && url.node ? formIn(url.node)?.kind : undefined);
	const entry = $derived(
		asked === 'package'
			? of?.packages.find((one) => namesPackage(url.node ?? '', one.package))
			: undefined
	);
	const finding = $derived.by(() => {
		if (!of || asked !== 'vulnerability') return undefined;
		// As on the map: an advisory that only has the ID as an alias is a node of its own.
		const isOfNode = ({ issue }: FindingRow) =>
			ids.vulnerability(issue.vulnerability_id) === url.node;
		const read = findingRows(of, undefined).filter(isOfNode);
		if (named?.found) read.push(...findingRows(named.found, undefined).filter(isOfNode));
		const own = [...onPage.filter(isOfNode), ...read].find(({ issue }) => issue.id === url.issue);
		return own ?? (reading ? undefined : firstToReview(read));
	});

	const listed = $derived(
		!finding || list.pages.cursor || onPage.some(({ issue }) => issue.id === finding.issue.id)
			? onPage
			: [...onPage, finding]
	);
	const drawing = $derived.by(() => {
		const text = finding
			? ids.vulnerability(finding.issue.vulnerability_id)
			: entry && ids.package(entry.package);
		if (!of || text === undefined) return undefined;
		const node = { text, found: named?.found };
		return draw({ answer: of, node, near: {}, now }, withFinding(firstRows(of), finding));
	});
	const runs = $derived.by(() => {
		if (!of) return () => undefined;
		const { items } = of.software;
		// Each one time, because their number says whether all deployed software was read.
		const later = software.filter(
			(row) => !items.some((one) => one.software.id === row.software.id)
		);
		return packageRuns(of, [...items, ...later]);
	});
	const stops = $derived<Stop[]>([
		...byGroup(listed)
			.flatMap(({ rows }) => rows)
			.map((row) => ({ id: row.issue.id, to: toFinding(row) })),
		...(of?.packages ?? []).map((one) => ({
			id: ids.package(one.package),
			to: toPackage(one.package)
		}))
	]);

	return {
		/** The complete answer; absent when the Table has only its first rows. */
		get answer() {
			return of;
		},
		get findings() {
			return listed;
		},
		get list() {
			return list;
		},
		/** Whether a package is in deployed software; undefined while nobody knows. */
		get runs() {
			return runs;
		},
		/** The ID of the selected finding or package: then no software is selected. */
		get selectedId() {
			return finding?.issue.id ?? (entry && ids.package(entry.package));
		},
		/** The selected node as the map draws it, and the rows that it is drawn from. */
		get node() {
			return drawing?.node;
		},
		get drawn() {
			return drawing?.rows;
		},
		/** The selected finding is still read. */
		get pending() {
			return reading && asked === 'vulnerability' && finding === undefined;
		},
		get stops() {
			return stops;
		}
	};
}

export type TableRows = ReturnType<typeof tableRows>;
