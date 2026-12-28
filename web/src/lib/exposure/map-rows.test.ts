// Story 6.4 (AC 3): what a roll-up reads: the next page, the other end of the order for the Not deployed band, and pages until a new vulnerability comes.
import { expect, test } from 'vitest';
import { answerTo, CVE, DIGEST, finding, row } from '../../routes/(app)/exposure/exposure-fixtures';
import type { VendorClaim } from '$lib/issues/issues';
import { isDeployed } from './answer';
import type { Answer, AnswerPage } from './ask';
import { answerMap } from './answer-map';
import { firstRows, merged, opened, withFinding, withSoftware, type Rows } from './map-rows';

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
const bands = ({ software }: Rows) => {
	const runs = software.filter(isDeployed).length;
	return [runs, software.length - runs];
};

test('3 deployed of 60: the roll-up adds the next 25', async () => {
	const { answer, read, calls } = served(3, 57);
	const rows = await opened(answer, firstRows(answer), 'not_deployed', read, 3);
	expect(bands(rows)).toEqual([3, 47]);
	expect(calls).toEqual([{ software: '25' }]);
	expect(bands(await opened(answer, rows, 'not_deployed', read, 3))).toEqual([3, 57]);
});

test('200 deployed: the Not deployed band comes from the other end, and nothing is there twice', async () => {
	const { answer, read, calls } = served(200, 30);
	const rows = await opened(answer, firstRows(answer), 'not_deployed', read, 25);
	expect(bands(rows)).toEqual([25, 25]);
	expect(calls).toEqual([{ order: { by: 'deployed', descending: false }, software: undefined }]);
	const both = await opened(answer, rows, 'deployed', read, 25);
	expect(bands(both)).toEqual([50, 25]);
	// The new ones bring a place each, and take no room from the others.
	expect(both.places).toBe(50);
	const all = await opened(answer, both, 'not_deployed', read, 50);
	expect(bands(all)[1]).toBe(30);
	expect(new Set(all.software.map((one) => one.software.id)).size).toBe(all.software.length);
});

test('selected software of another page is drawn as well, and its page still adds the others', async () => {
	const { all, answer, read } = served(0, 60);
	const rows = withSoftware(firstRows(answer), all[30]);
	expect(bands(rows)).toEqual([0, 26]);
	expect(withSoftware(rows, all[30])).toBe(rows);
	expect(bands(await opened(answer, rows, 'not_deployed', read, 0))).toEqual([0, 50]);
});

test('places: those of drawn software need no call; the others come with their software', async () => {
	const { answer, read, calls } = served(40, 0);
	const many = firstRows(answer);
	many.software[0].places = Array.from({ length: 30 }, (_, n) => ({
		...many.software[0].places[0],
		workload_name: `w${n}`
	}));
	const more = await opened(answer, many, 'places', read, 25);
	expect(more.places).toBe(50);
	expect(calls).toEqual([]);
	const next = await opened(answer, more, 'places', read, 54);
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
	expect(drawn(await opened(answer, rows, 'packages', read, 0))).toBe(40);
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
	const rows = merged(await opened(answer, before, 'not_deployed', read, 0), now);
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
	const rows = await opened(answer, firstRows(answer), 'vulnerabilities', read, 0);
	expect(calls).toEqual(['1', '2']);
	expect(rows.findings.map(({ id }) => id)).toEqual(['f1', 'x1', 'x2']);
});
