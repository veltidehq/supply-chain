// The map of an answer as the page holds it (UX-DR23), so that a look at the Table keeps what the roll-ups read.
import type { Answer } from './ask';
import { draw, type Drawing, type MapInput } from './drawing';
import { firstRows, type Rows } from './map-rows';

/** `input` gives nothing while no map shows. `waiting`: more is read, for which only the first drawing of an answer waits. */
export function mapState(input: () => (MapInput & { waiting: boolean }) | undefined) {
	let read = $state.raw<Rows>();
	const drawing = $derived.by((): Drawing | undefined => {
		const from = input();
		if (!from) return undefined;
		const base = read?.of === from.answer.id ? read : undefined;
		if (from.waiting && !base) return undefined;
		return draw(from, base ?? firstRows(from.answer));
	});
	// What was selected one time stays drawn, so that the map does not move under the reader.
	$effect(() => {
		if (drawing) read = drawing.rows;
	});
	return {
		get drawing() {
			return drawing;
		},
		keep: (rows: Rows) => void (read = rows),
		/** What was read of `answer`, also while the Table shows. */
		rowsOf: (answer: Answer): Rows => (read?.of === answer.id ? read : firstRows(answer))
	};
}
