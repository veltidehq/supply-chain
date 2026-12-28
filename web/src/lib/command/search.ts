// Palette search (UX-DR6): a pure ranking of the registered actions and of what the server found, grouped, with the matched label range; no fuzzy matching.
import { GROUPS, type Action, type Found, type Group } from './registry';

export type Result = {
	id: string;
	action: Action | Found;
	range: [start: number, end: number] | null;
};
export type ResultGroup = { group: Group; items: Result[] };

/** Above every action, so a late result never takes the row under ↵ from the answer to a complete question. */
export const BEST = 4;
/** After the actions whose words start with the text, before those that only contain it. */
export const FOUND = 1.5;

// A label prefix ranks above a word start, a word start above a substring, a substring above a keyword.
const PREFIX = 3;
const WORD_START = 2;
const SUBSTRING = 1;
const KEYWORD = 0.5;

type Scored = Result & { score: number };

/** The best label hit of `query` (lower case) in `label`, or a keyword hit; null when nothing matches. */
function score(action: Action, query: string): Scored | null {
	const label = action.label.toLowerCase();
	// Lower-casing can change the length ("İ" becomes two code units), so the offsets would not fit the label.
	const aligned = label.length === action.label.length;
	const found = (at: number, points: number): Scored => ({
		id: action.id,
		action,
		range: aligned ? [at, at + query.length] : null,
		score: points
	});
	if (label.startsWith(query)) return found(0, PREFIX);
	let first = -1;
	for (let at = label.indexOf(query); at >= 0; at = label.indexOf(query, at + 1)) {
		if (first < 0) first = at;
		if (!/[\p{L}\p{N}]/u.test(label[at - 1])) return found(at, WORD_START);
	}
	if (first >= 0) return found(first, SUBSTRING);
	const keyword = action.keywords?.some((word) => word.toLowerCase().includes(query));
	return keyword ? { id: action.id, action, range: null, score: KEYWORD } : null;
}

/** What the server found keeps its own score, and the range when its label has the text too. */
const placed = (found: Found, needle: string): Scored => ({
	id: found.id,
	action: found,
	range: score(found, needle)?.range ?? null,
	score: found.score
});

/** The actions that match `query` and the results `found` for it, grouped; groups by their best result (ties in GROUPS order), items by score then registration order. An empty query lists every action. */
export function search(actions: Action[], query: string, found: Found[] = []): ResultGroup[] {
	const needle = query.trim().toLowerCase();
	const scored = needle
		? [
				...actions.flatMap((action) => score(action, needle) ?? []),
				...found.map((item) => placed(item, needle))
			]
		: actions.map((action) => ({ id: action.id, action, range: null, score: 0 }));
	const groups = GROUPS.map((group) => {
		const items = scored
			.filter((item) => item.action.group === group)
			.sort((left, right) => right.score - left.score);
		return { group, items, best: items[0]?.score ?? 0 };
	}).filter((group) => group.items.length > 0);
	// Array sort is stable, so equal groups keep the GROUPS order.
	groups.sort((left, right) => right.best - left.best);
	return groups.map(({ group, items }) => ({
		group,
		items: items.map(({ id, action, range }) => ({ id, action, range }))
	}));
}

/** The number of results across every group. */
export const resultCount = (groups: ResultGroup[]): number =>
	groups.reduce((count, group) => count + group.items.length, 0);
