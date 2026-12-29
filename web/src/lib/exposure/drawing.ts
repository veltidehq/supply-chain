// What the map of an answer draws (UX-DR23, UX-DR24): the map of its shape with the rows of the selected node and of the node that the reader came from, and which node is selected. Pure.
import type { SoftwareRow } from './answer';
import { answerMap, type Drawn } from './answer-map';
import type { Answer } from './ask';
import { formIn, groupOf, namesPackage, withCameFrom } from './centre';
import type { FindingRow } from './fingerprint';
import { ids, isStop, type ExposureMap, type MapNode } from './map';
import { withFinding, withNode, withSoftware, type Rows } from './map-rows';
import type { Neighbours } from './neighbours';
import { placeMap } from './place-map';
import { softwareMap } from './software-map';

/** The rows of one node, which are perhaps not on the first page; `found` is absent when they are, or could not be read. */
export type Asked = { text: string; found?: Answer };
export type MapInput = {
	/** The complete answer, on its first page. */
	answer: Answer;
	/** The selected software. */
	row?: SoftwareRow;
	/** The selected finding of a fingerprint. */
	finding?: FindingRow;
	/** The node that the URL names. */
	node?: Asked;
	/** The question before this one. */
	step?: Asked;
	/** The first pages of the neighbours. */
	near: { packages?: Neighbours; copies?: Neighbours };
	now: number;
};
export type Drawing = {
	map: ExposureMap;
	rows: Rows;
	/** `rows` with what only this drawing has. */
	drawn: Drawn;
	/** The software that a fingerprint's answer is about. */
	centre?: SoftwareRow;
	/** The selected node that is neither a row of the list nor that software. */
	node?: MapNode;
	/** The URL names it, so it is no default. */
	named: boolean;
	selectedId?: string;
};

export function draw(from: MapInput, base: Rows): Drawing {
	const { answer, row, finding, node: named, step, near, now } = from;
	const { kind, text } = answer.query;
	const centre = kind === 'digest' ? answer.software.items[0] : undefined;

	let rows = centre ? withFinding(base, finding) : withSoftware(base, row);
	for (const one of [named, step]) if (one?.found) rows = withNode(rows, one.text, one.found);
	const first = near.copies;
	if (!rows.copies && first)
		rows = { ...rows, copies: first.copies, copiesNext: { cursor: first.page.next_cursor } };
	// A step names a package in its own words, which its node can have in others.
	const wanted = answer.packages.filter((one) => step && namesPackage(step.text, one.package));
	// Apart from the rows: those are kept, so they are a new object only when there is a new row.
	const drawn: Drawn = {
		...rows,
		must: new Set([
			...[named?.text, step?.text].filter((one) => one !== undefined),
			...wanted.map((one) => ids.package(one.package))
		]),
		cleanTotal: rows.cleanNext?.total ?? near.packages?.page.total,
		copiesTotal: rows.copiesNext?.total ?? first?.page.total
	};

	const place = kind === 'place' ? answer.software.items[0]?.places[0] : undefined;
	const about = formIn(text)?.kind;
	const map = withCameFrom(
		centre
			? softwareMap(answer, centre, drawn, now)
			: place
				? placeMap(answer, place, drawn, now)
				: answerMap(
						answer,
						drawn,
						now,
						about === 'package' || about === 'vulnerability' ? about : undefined
					),
		step?.text
	);
	const own = map.nodes.find(
		(one) =>
			one.id === named?.text &&
			isStop(one) &&
			// Other software has `software=`.
			(one.subject.kind !== 'software' || one.centre === true)
	);
	const shown = own ?? (named && groupOf(map, named.text));
	const middle = centre || row ? undefined : map.nodes.find((one) => one.centre);
	const node = shown ?? middle;
	const finds = finding && ids.vulnerability(finding.issue.vulnerability_id);
	const software = centre ?? row;
	return {
		map,
		rows,
		drawn,
		centre,
		node,
		named: shown !== undefined,
		selectedId: node?.id ?? finds ?? (software && ids.software(software.software.id))
	};
}
