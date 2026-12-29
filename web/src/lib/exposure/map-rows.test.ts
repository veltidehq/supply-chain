// Story 6.4 (AC 3): what a roll-up reads: the next page, the other end of the order for the Not deployed band, and pages until a new vulnerability comes.
import { expect, test } from 'vitest';
import { answerTo, CVE, DIGEST, finding, row } from '../../routes/(app)/exposure/exposure-fixtures';
import type { VendorClaim } from '$lib/issues/issues';
import { isDeployed } from './answer';
import type { Answer, AnswerPage } from './ask';
import { answerMap } from './answer-map';
import { draw } from './drawing';
import {
	firstRows,
	merged,
	opened,
	withFinding,
	withSoftware,
	type ReadNeighbours,
	type Rows
} from './map-rows';

/** An answer with `deployed` and `not` pieces of software, and a server that has their pages in both orders. */
function served(deployed: number, not: number) {
	const all = Array.from({ length: deployed + not }, (_, n) =>
		row(n + 1, `app-${n + 1}`, { copies: n < deployed ? 1 : 0 })
	);
	const whole = answerTo(CVE, { rows: all });
	const calls: AnswerPage[] = [];
	const pageOf = ({ order, software: cursor = '0' }: AnswerPage): Answer => {
		const rows = order ? [...all].sort((a, b) => +isDeployed(a) - +isDeployed(b)) : all;
		const [from, to] = [Number(cursor), Number(cursor) + 25];
		const page = { total: all.length, next_cursor: to < all.length ? `${to}` : undefined };
		return { ...whole, software: { items: rows.slice(from, to), page } };
	};
	const read = (page: AnswerPage) => {
		calls.push(page);
		return Promise.resolve(pageOf(page));
	};
	return { all, answer: pageOf({}), read, calls };
}
const noRead = () => Promise.reject(new Error('not asked for'));
const noNear = () => Promise.reject(new Error('not asked for'));
const bands = ({ software }: Rows) => {
	const runs = software.filter(isDeployed).length;
	return [runs, software.length - runs];
};

test('3 deployed of 60: the roll-up adds the next 25', async () => {
	const { answer, read, calls } = served(3, 57);
	const rows = await opened(answer, firstRows(answer), 'not_deployed', read, 3, noNear);
	expect(bands(rows)).toEqual([3, 47]);
	expect(calls).toEqual([{ software: '25' }]);
	expect(bands(await opened(answer, rows, 'not_deployed', read, 3, noNear))).toEqual([3, 57]);
});

test('200 deployed: the Not deployed band comes from the other end, and nothing is there twice', async () => {
	const { answer, read, calls } = served(200, 30);
	const rows = await opened(answer, firstRows(answer), 'not_deployed', read, 25, noNear);
	expect(bands(rows)).toEqual([25, 25]);
	expect(calls).toEqual([{ order: { by: 'deployed', descending: false }, software: undefined }]);
	const both = await opened(answer, rows, 'deployed', read, 25, noNear);
	expect(bands(both)).toEqual([50, 25]);
	// The new ones bring a place each, and take no room from the others.
	expect(both.places).toBe(50);
	const all = await opened(answer, both, 'not_deployed', read, 50, noNear);
	expect(bands(all)[1]).toBe(30);
	expect(new Set(all.software.map((one) => one.software.id)).size).toBe(all.software.length);
});

test('selected software of another page is drawn as well, and its page still adds the others', async () => {
	const { all, answer, read } = served(0, 60);
	const rows = withSoftware(firstRows(answer), all[30]);
	expect(bands(rows)).toEqual([0, 26]);
	expect(withSoftware(rows, all[30])).toBe(rows);
	expect(bands(await opened(answer, rows, 'not_deployed', read, 0, noNear))).toEqual([0, 50]);
});

test('places: those of drawn software need no call; the others come with their software', async () => {
	const { answer, read, calls } = served(40, 0);
	const many = firstRows(answer);
	many.software[0].places = Array.from({ length: 30 }, (_, n) => ({
		...many.software[0].places[0],
		workload_name: `w${n}`
	}));
	const more = await opened(answer, many, 'places', read, 25, noNear);
	expect(more.places).toBe(50);
	expect(calls).toEqual([]);
	const next = await opened(answer, more, 'places', read, 54, noNear);
	expect(bands(next)).toEqual([40, 0]);
	expect(next.places).toBeGreaterThan(54);
});

test('packages: the answer has them all, so the next 25 need no call', async () => {
	const { answer, read, calls } = served(1, 0);
	answer.packages = Array.from({ length: 40 }, (_, n) => ({
		package: { name: `p-${n}`, version: '1', type: 'npm' },
		software: 1,
		findings: 1
	}));
	answer.counts.packages = 40;
	const drawn = (rows: Rows) =>
		answerMap(answer, rows, 0).nodes.filter(({ subject }) => subject.kind === 'package').length;
	const rows = firstRows(answer);
	expect(drawn(rows)).toBe(25);
	expect(drawn(await opened(answer, rows, 'packages', read, 0, noNear))).toBe(40);
	expect(calls).toEqual([]);
});

test('what vendors say comes with each finding, also with a selected one of another page', () => {
	const claim = { vendor: 'Acme' } as VendorClaim;
	const answer = answerTo(DIGEST, { kind: 'digest' });
	answer.findings.items[0].vendor_claims = [claim];
	const rows = firstRows(answer);
	expect(rows.claims).toEqual({ f1: [claim] });
	const both = withFinding(rows, { issue: finding('f9'), claims: [claim] });
	expect(both.findings.map(({ id }) => id)).toEqual(['f1', 'f9']);
	expect(both.claims.f9).toEqual([claim]);
});

test('what was selected while a roll-up was read stays', async () => {
	const { all, answer, read } = served(0, 100);
	const before = firstRows(answer);
	const now = withSoftware(before, all[80]);
	const rows = merged(await opened(answer, before, 'not_deployed', read, 0, noNear), now);
	expect(rows.software).toHaveLength(51);
	expect(rows.software.at(-1)).toBe(all[80]);
	expect(rows.pages.read).toBe(50);
});

test('findings: it reads on while a page has only known vulnerabilities', async () => {
	const answer = answerTo(DIGEST, { kind: 'digest' });
	answer.findings.page.next_cursor = '1';
	const calls: (string | undefined)[] = [];
	const read = ({ findings: cursor }: AnswerPage) => {
		calls.push(cursor);
		const id = cursor === '1' ? CVE : 'CVE-2';
		const items = [{ issue: finding(`x${cursor}`, { vulnerability_id: id }), vendor_claims: [] }];
		const next_cursor = cursor === '1' ? '2' : '3';
		return Promise.resolve({ ...answer, findings: { items, page: { total: 9, next_cursor } } });
	};
	const rows = await opened(answer, firstRows(answer), 'vulnerabilities', read, 0, noNear);
	expect(calls).toEqual(['1', '2']);
	expect(rows.findings.map(({ id }) => id)).toEqual(['f1', 'x1', 'x2']);
});

test('the neighbours end with their last page, also when some are gone since the first one', async () => {
	const answer = answerTo(DIGEST, { kind: 'digest' });
	const asked: (string | undefined)[] = [];
	const copy = (pod: string) => ({ ...answer.software.items[0].places[0], pod, container: 'app' });
	const clean = (name: string) => ({ name, version: '1', type: 'npm' });
	// 30 at first; the second page has one of the first again and no next one.
	const near: ReadNeighbours = (_, cursor) => {
		asked.push(cursor);
		const names = cursor ? ['b', 'c'] : ['a', 'b'];
		return Promise.resolve({
			copies: names.map(copy),
			packages: names.map(clean),
			page: { total: 30, ...(cursor ? {} : { next_cursor: 'next' }) },
			provenance: answer.provenance
		});
	};
	for (const [opens, list] of [
		['copies', ({ copies }: Rows) => copies?.map(({ pod }) => pod)],
		['rest', (rows: Rows) => rows.clean?.map(({ name }) => name)]
	] as const) {
		const one = await opened(answer, firstRows(answer), opens, noRead, 0, near);
		const two = await opened(answer, one, opens, noRead, 0, near);
		expect(list(two), opens).toEqual(['a', 'b', 'c']);
		const first = await near(opens === 'copies' ? 'copies' : 'packages');
		const { drawn } = draw({ answer, near: { packages: first, copies: first }, now: 0 }, two);
		expect(opens === 'copies' ? drawn.copiesTotal : drawn.cleanTotal, opens).toBe(3);
	}
	expect(asked.filter((cursor) => cursor === 'next')).toHaveLength(2);
});
