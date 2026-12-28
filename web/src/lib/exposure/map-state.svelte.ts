// What the map of an answer draws and its selected node (UX-DR23). The page holds it, so that a look at the Table keeps what the roll-ups read.
import type { SoftwareRow } from './answer';
import { answerMap } from './answer-map';
import type { Answer } from './ask';
import type { FindingRow } from './fingerprint';
import { ids, isStop, type ExposureMap, type MapNode } from './map';
import { firstRows, withFinding, withSoftware, type Rows } from './map-rows';
import { softwareMap } from './software-map';

export type MapInput = {
	/** The complete answer, on its first page. */
	answer: Answer;
	/** The selected software. */
	row?: SoftwareRow;
	/** The selected finding of a fingerprint. */
	finding?: FindingRow;
	/** The node that the URL names. */
	named?: string;
	now: number;
};
export type Drawing = {
	map: ExposureMap;
	rows: Rows;
	/** The software that a fingerprint's answer is about. */
	centre?: SoftwareRow;
	/** The node of the URL, when the map has it. */
	node?: MapNode;
	selectedId?: string;
};

/** `input` gives nothing while no map shows. */
export function mapState(input: () => MapInput | undefined) {
	let read = $state.raw<Rows>();
	const drawing = $derived.by((): Drawing | undefined => {
		const from = input();
		if (!from) return undefined;
		const { answer, row, finding, named, now } = from;
		const centre = answer.query.kind === 'digest' ? answer.software.items[0] : undefined;
		const base = read?.of === answer.id ? read : firstRows(answer);
		const rows = centre ? withFinding(base, finding) : withSoftware(base, row);
		const map = centre ? softwareMap(answer, centre, rows, now) : answerMap(answer, rows, now);
		const node = map.nodes.find(
			(one) =>
				one.id === named &&
				isStop(one) &&
				// Other software has `software=`.
				(one.subject.kind !== 'software' || one.centre === true)
		);
		const shown = centre ?? row;
		const finds = finding && ids.vulnerability(finding.issue.vulnerability_id);
		return {
			map,
			rows,
			centre,
			node,
			selectedId: node?.id ?? finds ?? (shown && ids.software(shown.software.id))
		};
	});
	// What was selected one time stays drawn, so that the map does not move under the reader.
	$effect(() => {
		if (drawing) read = drawing.rows;
	});
	return {
		get drawing() {
			return drawing;
		},
		keep: (rows: Rows) => void (read = rows)
	};
}
