// The rows of an answer that its map draws (UX-DR23, UX-DR24): the first page, what each roll-up read after it, and the rows of the selected node and of the one that the reader came from.
import type { VendorClaim } from '$lib/issues/issues';
import type { FindingRow } from './fingerprint';
import { isDeployed, reported, type SoftwareRow } from './answer';
import type { Drawn } from './answer-map';
import { PAGE_SIZE, type Answer, type AnswerPage } from './ask';
import { formIn } from './centre';
import { ids, packageKey, placeKey, TIER_LIMIT, type Opens } from './map';
import type { Neighbours, NeighbourTier } from './neighbours';
import { digestIn } from './question';

/** Pages that follow each other; `next` is absent after the last one. */
type Stream = { next?: string; read: number };
export type Rows = Drawn & {
	/** The answer that they are of. */
	of: string;
	/** Deployed first, as the list has them. */
	pages: Stream;
	/** Not deployed first, for a band that the list reaches only after all deployed software. */
	reversed: Stream & { started: boolean };
	issues: Stream;
	/** What vendors say about each finding that was read, by its ID. */
	claims: Record<string, VendorClaim[]>;
	/** The next pages of the neighbours; absent before the first one is drawn. */
	cleanNext?: NextPage;
	copiesNext?: NextPage;
};
/** `total` is known after the last page: some can have stopped since the first one said how many there are. */
type NextPage = { cursor?: string; total?: number };
const next = (page: Neighbours['page'], all: unknown[]): NextPage =>
	page.next_cursor === undefined ? { total: all.length } : { cursor: page.next_cursor };
export type Read = (page: AnswerPage) => Promise<Answer>;
export type ReadNeighbours = (tier: NeighbourTier, cursor?: string) => Promise<Neighbours>;

const claimsOf = ({ findings: { items } }: Answer): Rows['claims'] =>
	Object.fromEntries(items.map(({ issue, vendor_claims: claims }) => [issue.id, claims]));

const NOT_DEPLOYED_FIRST = { by: 'deployed', descending: false } as const;

export const firstRows = (answer: Answer): Rows => ({
	of: answer.id,
	software: answer.software.items,
	findings: answer.findings.items.map(({ issue }) => issue),
	packages: TIER_LIMIT,
	places: TIER_LIMIT,
	pages: { next: answer.software.page.next_cursor, read: answer.software.items.length },
	reversed: { read: 0, started: false },
	issues: { next: answer.findings.page.next_cursor, read: answer.findings.items.length },
	claims: claimsOf(answer)
});

const unique = <T>(rows: T[], id: (row: T) => string): T[] =>
	[...new Map(rows.toReversed().map((row) => [id(row), row])).values()].toReversed();

const softwareId = ({ software }: SoftwareRow) => software.id;

/** `rows` with `one`, which stays drawn after the reader selects something else. */
export const withSoftware = (rows: Rows, one: SoftwareRow | undefined): Rows =>
	!one || rows.software.some((row) => softwareId(row) === softwareId(one))
		? rows
		: { ...rows, software: [...rows.software, one] };
export const withFinding = (rows: Rows, one: FindingRow | undefined): Rows =>
	!one || rows.findings.some(({ id }) => id === one.issue.id)
		? rows
		: {
				...rows,
				findings: [...rows.findings, one.issue],
				claims: { ...rows.claims, [one.issue.id]: one.claims }
			};

/** `rows` with those of the node `text` in `found`: its software, or its findings. */
export function withNode(rows: Rows, text: string, found: Answer): Rows {
	const kind = formIn(text)?.kind;
	if (kind === 'place' || kind === 'software' || digestIn(text) || text.startsWith('software:'))
		return withSoftware(rows, found.software.items[0]);
	return found.findings.items.reduce(
		(all, { issue, vendor_claims: claims }) => withFinding(all, { issue, claims }),
		rows
	);
}

/** `rows` with what `now` got while they were read. */
export const merged = (rows: Rows, now: Rows): Rows => ({
	...rows,
	software: unique([...rows.software, ...now.software], softwareId),
	findings: unique([...rows.findings, ...now.findings], ({ id }) => id),
	claims: { ...now.claims, ...rows.claims }
});

/** The places of the drawn software, each one time. */
const placesKnown = ({ software }: Rows): number =>
	new Set(software.flatMap(({ places }) => places.map(placeKey))).size;

/** What `rows` are after the roll-up `opens` opened: at least one more node of it, while the answer has one. */
export async function opened(
	answer: Answer,
	rows: Rows,
	opens: Opens,
	read: Read,
	shownPlaces: number,
	near: ReadNeighbours
): Promise<Rows> {
	if (opens === 'rest') {
		const { packages, page } = await near('packages', rows.cleanNext?.cursor);
		const clean = unique([...(rows.clean ?? []), ...packages], packageKey);
		return { ...rows, clean, cleanNext: next(page, clean) };
	}
	if (opens === 'copies') {
		const read = await near('copies', rows.copiesNext?.cursor);
		const copies = unique([...(rows.copies ?? []), ...read.copies], (copy) =>
			ids.copy({ ...copy, copies: 1 }, copy)
		);
		return { ...rows, copies, copiesNext: next(read.page, copies) };
	}
	if (opens === 'packages') return { ...rows, packages: rows.packages + TIER_LIMIT };
	if (opens === 'vulnerabilities') return moreFindings(rows, read);
	if (opens !== 'places') return moreSoftware(answer, rows, opens === 'deployed', read);
	const more = { ...rows, places: Math.max(rows.places, shownPlaces) + TIER_LIMIT };
	// The other places are of software that is not drawn yet.
	return placesKnown(rows) > shownPlaces || answer.query.kind === 'digest'
		? more
		: moreSoftware(answer, more, true, read);
}

/** A vulnerability in several versions can fill a page without a new one. */
async function moreFindings(rows: Rows, read: Read): Promise<Rows> {
	const known = new Set(rows.findings.map((one) => one.vulnerability_id));
	let now = rows;
	while (now.issues.next) {
		const answer = await read({ findings: now.issues.next });
		const { items, page } = answer.findings;
		const issues = items.map(({ issue }) => issue);
		now = {
			...now,
			findings: unique([...now.findings, ...issues], ({ id }) => id),
			issues: { next: page.next_cursor, read: now.issues.read + items.length },
			claims: { ...now.claims, ...claimsOf(answer) }
		};
		if (issues.some((one) => !known.has(one.vulnerability_id))) break;
	}
	return now;
}

async function moreSoftware(
	answer: Answer,
	rows: Rows,
	deployed: boolean,
	read: Read
): Promise<Rows> {
	const known = new Set(rows.software.map(softwareId));
	const total = answer.counts.deployed ?? 0;
	let now = rows;
	for (;;) {
		// While the next page has deployed software only, the other end of the order has the band.
		const other = !deployed && reported(answer) && now.pages.read + PAGE_SIZE <= total;
		const { next } = other ? now.reversed : now.pages;
		if (!next && !(other && !now.reversed.started)) return now;
		const { items, page } = (
			await read({ ...(other ? { order: NOT_DEPLOYED_FIRST } : {}), software: next })
		).software;
		const stream = (last: Stream): Stream => ({
			next: page.next_cursor,
			read: last.read + items.length
		});
		const software = unique([...now.software, ...items], softwareId);
		// Each new one brings its first place, which takes no room from the places that are drawn.
		const runs = software.filter(isDeployed).length - now.software.filter(isDeployed).length;
		now = {
			...now,
			software,
			places: now.places + runs,
			...(other
				? { reversed: { ...stream(now.reversed), started: true } }
				: { pages: stream(now.pages) })
		};
		const inBand = (row: SoftwareRow) => !reported(answer) || isDeployed(row) === deployed;
		if (items.some((row) => !known.has(softwareId(row)) && inBand(row))) return now;
	}
}
